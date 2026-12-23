#include <array>
#include <atomic>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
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
static jmethodID breakPointStepped = NULL;
static jmethodID liftSkippedBreakPoint = NULL;
static jmethodID onStep = NULL;
static jmethodID hookCode = NULL;
static jmethodID onSteps = NULL;
static jmethodID handleMemoryReadFailed = NULL;
static jmethodID handleMemoryWriteFailed = NULL;
static jclass cDynarmicException = NULL;

/*
 * The host memory of the page holding the address, null when it is not mapped.
 */
static char *get_memory_page(u64 vaddr, size_t num_page_table_entries, void **page_table, far_page_map *far_pages) {
    u64 idx = vaddr >> DYN_PAGE_BITS;
    if(idx < num_page_table_entries) {
      return (char *)page_table[idx];
    }
    auto it = far_pages->find(idx);
    return it == far_pages->end() ? NULL : (char *)it->second;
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

// The words of a record of the step ring, and of what reg_read_batch64 reads: x0-x30, sp, pc and pstate
static const size_t STEP_RECORD_WORDS = 34;

/*
 * The code the code hooks of Java cover, and the single step of the debugger: run_loop runs them by steps, an
 * instruction at a time, with Java called before each. The translated blocks end before the code the hooks cover, so
 * that a run reaching it halts: see MemoryReadCode.
 */
struct step_state {
    // As unicorn has them: end is inclusive, and begin > end covers every address
    std::vector<std::pair<u64, u64>> ranges;
    // The debugger single-steps: every instruction runs by a step
    bool single_step = false;
    // A step runs: MemoryReadCode reads the code the hooks cover, which the step translates
    bool stepping = false;
    // A run, not a step, runs: a halt makes it stop for the steps
    bool running = false;
    // The run halted at code it could not translate, which the next step runs: see NoExecuteFault
    bool force_step = false;
    // Java asked the run to stop, by emu_stop, which another thread may call: see run_loop for one in an IT block
    std::atomic<bool> stop{false};
    // The step ring of set_step_ring, null when Java calls the hooks before each step: an A64 instance's only. Its
    // records, ring_count of them, are the steps run since Java last saw them, as each instruction saw the registers
    u64 *ring = NULL;
    u32 ring_capacity = 0;
    u32 ring_count = 0;
    // The step that runs has a record: see ExceptionRaised
    bool recording = false;
    // The next step runs without a record, with Java called before it: see ExceptionRaised
    bool redo = false;
    // Java wrote the pc, which was pc_written_from, as pc_value has them: see take_pc_written
    bool pc_written = false;
    u64 pc_written_from = 0;

    // Whether a step of code the hooks cover is recorded, for Java to call them after it: not while the debugger
    // single-steps
    bool records() const {
        return ring && !single_step && !redo;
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

    bool covers(u64 pc) const {
        for(const auto &range : ranges) {
            if(range.first > range.second || (pc >= range.first && pc <= range.second)) {
                return true;
            }
        }
        return false;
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
        return MemoryRead32(vaddr);
    }

#ifndef DYNARMIC_MASTER
    u16 MemoryReadThumbCode(u32 vaddr) override {
        u16 code = MemoryRead16(vaddr);
//        printf("MemoryReadThumbCode[%s->%s:%d]: vaddr=0x%x, code=0x%04x\n", __FILE__, __func__, __LINE__, vaddr, code);
        return code;
    }
#endif

    u8 MemoryRead8(u32 vaddr) override {
        u8 *dest = (u8 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead8[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 1);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u16 MemoryRead16(u32 vaddr) override {
        if(vaddr & 1) {
            const u8 a{MemoryRead8(vaddr)};
            const u8 b{MemoryRead8(vaddr + sizeof(u8))};
            return (static_cast<u16>(b) << 8) | a;
        }
        u16 *dest = (u16 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead16[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 2);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u32 MemoryRead32(u32 vaddr) override {
        if(vaddr & 3) {
            const u16 a{MemoryRead16(vaddr)};
            const u16 b{MemoryRead16(vaddr + sizeof(u16))};
            return (static_cast<u32>(b) << 16) | a;
        }
        u32 *dest = (u32 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
//            printf("MemoryRead32[%s->%s:%d]: vaddr=0x%x, value=0x%x\n", __FILE__, __func__, __LINE__, vaddr, dest[0]);
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead32[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 4);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u64 MemoryRead64(u32 vaddr) override {
        if(vaddr & 7) {
            const u32 a{MemoryRead32(vaddr)};
            const u32 b{MemoryRead32(vaddr + sizeof(u32))};
            return (static_cast<u64>(b) << 32) | a;
        }
        u64 *dest = (u64 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead64[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 8);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }

    void MemoryWrite8(u32 vaddr, u8 value) override {
        u8 *dest = (u8 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite8[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 1);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite16(u32 vaddr, u16 value) override {
        if(vaddr & 1) {
            MemoryWrite8(vaddr, static_cast<u8>(value));
            MemoryWrite8(vaddr + sizeof(u8), static_cast<u8>(value >> 8));
            return;
        }
        u16 *dest = (u16 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite16[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 2);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite32(u32 vaddr, u32 value) override {
        if(vaddr & 3) {
            MemoryWrite16(vaddr, static_cast<u16>(value));
            MemoryWrite16(vaddr + sizeof(u16), static_cast<u16>(value >> 16));
            return;
        }
        u32 *dest = (u32 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite32[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 4);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite64(u32 vaddr, u64 value) override {
        if(vaddr & 7) {
            MemoryWrite32(vaddr, static_cast<u32>(value));
            MemoryWrite32(vaddr + sizeof(u32), static_cast<u32>(value >> 32));
            return;
        }
        u64 *dest = (u64 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite64[%s->%s:%d]: vaddr=0x%x\n", __FILE__, __func__, __LINE__, vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 8);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }

    bool MemoryWriteExclusive8(u32 vaddr, u8 value, u8 expected) override {
        MemoryWrite8(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive16(u32 vaddr, u16 value, u16 expected) override {
        MemoryWrite16(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive32(u32 vaddr, u32 value, u32 expected) override {
        MemoryWrite32(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive64(u32 vaddr, u64 value, u64 expected) override {
        MemoryWrite64(vaddr, value);
        return true;
    }

    /*
     * The code of the instruction at the pc: a Thumb one by halfwords, as they are in memory.
     */
    std::string instruction_at(u32 pc) {
        if((cpu->Cpsr() & 0x20) == 0) {
            return fmt::format("{:08x}", MemoryRead32(pc));
        }
        u16 first = MemoryRead16(pc);
        if(first < 0xe800) {
            return fmt::format("{:04x}", first);
        }
        return fmt::format("{:04x} {:04x}", first, MemoryRead16(pc + 2));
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
        if(exception == Dynarmic::A32::Exception::NoExecuteFault) { // Code a hook covers, which run_loop steps
            cpu->Regs()[15] = pc;
            steps.force_step = true;
            cpu->HaltExecution(STEP_CODE);
            return;
        }
        bool isBkpt = exception == Dynarmic::A32::Exception::Breakpoint;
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
            bool lifted = env->CallBooleanMethod(callback, liftSkippedBreakPoint, (jlong) pc) == JNI_TRUE;
            if(env->ExceptionCheck()) {
                cpu->HaltExecution();
                cachedJVM->DetachCurrentThread();
                return;
            }
            if(lifted) {
                step_over = true;
                cpu->HaltExecution(STEP_OVER);
                cachedJVM->DetachCurrentThread();
                return;
            }
        }
        bool breakpoint = env->CallBooleanMethod(callback, handleExceptionRaised, pc, exception) == JNI_TRUE;
        if(!isBkpt) { // The debugger saw it: the run stops there
            fail_at(env, pc, "Dynarmic raised " + exception_name(exception) + " for the instruction");
            cachedJVM->DetachCurrentThread();
            return;
        }
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
        if(breakpoint) { // The PC is at the instruction under the breakpoint, which run_loop steps
            step_over = true;
            cpu->HaltExecution(STEP_OVER);
        } else if(cpu->Regs()[15] == pc) { // A BKPT of the guest's own: on after it, unless the hooks moved the PC
            cpu->Regs()[15] = next;
            cpu->SetCpsr(advance_it(cpu->Cpsr()));
        } else { // Out of any IT block, as unicorn leaves it for a pc a callback wrote
            cpu->SetCpsr(cpu->Cpsr() & ~CPSR_IT_MASK);
        }
    }

    void CallSVC(u32 swi) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        env->CallVoidMethod(callback, callSVC, cpu->Regs()[15], swi);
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
    Dynarmic::A32::Jit *cpu;
    bool step_over = false;
    step_state steps;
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
        u32 code = MemoryRead32(vaddr);
//        printf("MemoryReadCode[%s->%s:%d]: vaddr=0x%llx, code=0x%08x\n", __FILE__, __func__, __LINE__, vaddr, code);
        return code;
    }

    u8 MemoryRead8(u64 vaddr) override {
        u8 *dest = (u8 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead8[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 1);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u16 MemoryRead16(u64 vaddr) override {
        if(vaddr & 1) {
            const u8 a{MemoryRead8(vaddr)};
            const u8 b{MemoryRead8(vaddr + sizeof(u8))};
            return (static_cast<u16>(b) << 8) | a;
        }
        u16 *dest = (u16 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead16[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 2);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u32 MemoryRead32(u64 vaddr) override {
        if(vaddr & 3) {
            const u16 a{MemoryRead16(vaddr)};
            const u16 b{MemoryRead16(vaddr + sizeof(u16))};
            return (static_cast<u32>(b) << 16) | a;
        }
        u32 *dest = (u32 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead32[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 4);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    u64 MemoryRead64(u64 vaddr) override {
        if(vaddr & 7) {
            const u32 a{MemoryRead32(vaddr)};
            const u32 b{MemoryRead32(vaddr + sizeof(u32))};
            return (static_cast<u64>(b) << 32) | a;
        }
        u64 *dest = (u64 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            return dest[0];
        } else {
            fprintf(stderr, "MemoryRead64[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryReadFailed, vaddr, 8);
            cachedJVM->DetachCurrentThread();
            abort();
            return 0;
        }
    }
    Dynarmic::A64::Vector MemoryRead128(u64 vaddr) override {
        return {MemoryRead64(vaddr), MemoryRead64(vaddr + 8)};
    }

    void MemoryWrite8(u64 vaddr, u8 value) override {
        u8 *dest = (u8 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite8[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 1);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite16(u64 vaddr, u16 value) override {
        if(vaddr & 1) {
            MemoryWrite8(vaddr, static_cast<u8>(value));
            MemoryWrite8(vaddr + sizeof(u8), static_cast<u8>(value >> 8));
            return;
        }
        u16 *dest = (u16 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite16[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 2);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite32(u64 vaddr, u32 value) override {
        if(vaddr & 3) {
            MemoryWrite16(vaddr, static_cast<u16>(value));
            MemoryWrite16(vaddr + sizeof(u16), static_cast<u16>(value >> 16));
            return;
        }
        u32 *dest = (u32 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite32[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 4);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite64(u64 vaddr, u64 value) override {
        if(vaddr & 7) {
            MemoryWrite32(vaddr, static_cast<u32>(value));
            MemoryWrite32(vaddr + sizeof(u32), static_cast<u32>(value >> 32));
            return;
        }
        u64 *dest = (u64 *) get_memory(vaddr, num_page_table_entries, page_table, far_pages);
        if(dest) {
            dest[0] = value;
        } else {
            fprintf(stderr, "MemoryWrite64[%s->%s:%d]: vaddr=%p\n", __FILE__, __func__, __LINE__, (void*)vaddr);
            JNIEnv *env;
            cachedJVM->AttachCurrentThread((void **)&env, NULL);
            env->CallVoidMethod(callback, handleMemoryWriteFailed, vaddr, 8);
            cachedJVM->DetachCurrentThread();
            abort();
        }
    }
    void MemoryWrite128(u64 vaddr, Dynarmic::A64::Vector value) override {
        MemoryWrite64(vaddr, value[0]);
        MemoryWrite64(vaddr + 8, value[1]);
    }

    bool MemoryWriteExclusive8(u64 vaddr, std::uint8_t value, std::uint8_t expected) override {
        MemoryWrite8(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive16(u64 vaddr, std::uint16_t value, std::uint16_t expected) override {
        MemoryWrite16(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive32(u64 vaddr, std::uint32_t value, std::uint32_t expected) override {
        MemoryWrite32(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive64(u64 vaddr, std::uint64_t value, std::uint64_t expected) override {
        MemoryWrite64(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive128(u64 vaddr, Dynarmic::A64::Vector value, Dynarmic::A64::Vector expected) override {
        MemoryWrite128(vaddr, value);
        return true;
    }

    /*
     * Stops the run at the instruction at the pc with a DynarmicException that tells what is wrong with it, after the
     * hooks saw the steps recorded; not when a Java exception is pending already.
     */
    void fail_at(JNIEnv *env, u64 pc, const std::string &what) {
        cpu->SetPC(pc);
        if(!env->ExceptionCheck() && steps.flush(env, callback)) {
            std::string msg = fmt::format("{} at pc=0x{:x}: {:08x}", what, pc, MemoryRead32(pc));
            env->ThrowNew(cDynarmicException, msg.c_str());
        }
        cpu->HaltExecution(EMU_STOP);
    }

    void InterpreterFallback(u64 pc, std::size_t num_instructions) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        fail_at(env, pc, "Dynarmic cannot decode the instruction");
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
        if(exception == Dynarmic::A64::Exception::NoExecuteFault) { // Code a hook covers, which run_loop steps
            cpu->SetPC(pc);
            steps.force_step = true;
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
        bool isBrk = false;
        switch (exception) {
            case Dynarmic::A64::Exception::Yield:
                return;
            case Dynarmic::A64::Exception::Breakpoint: // brk
                isBrk = true;
            case Dynarmic::A64::Exception::WaitForInterrupt:
            case Dynarmic::A64::Exception::WaitForEvent:
            case Dynarmic::A64::Exception::SendEvent:
            case Dynarmic::A64::Exception::SendEventLocal:
            default:
                break;
        }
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
            step_over = true;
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
        return 0x10000000000ULL;
    }

    u64 tpidrro_el0 = 0;
    u64 tpidr_el0 = 0;
    size_t num_page_table_entries;
    void **page_table = NULL;
    far_page_map *far_pages = NULL;
    jobject callback = NULL;
    Dynarmic::A64::Jit *cpu;
    bool step_over = false;
    step_state steps;
};

typedef struct dynarmic {
  bool is64Bit;
  // By page number: the host memory of each page mapped, null when not
  size_t num_page_table_entries;
  void **page_table;
  far_page_map *far_pages;
  u64 mapped_pages;
  DynarmicCallbacks64 *cb64;
  Dynarmic::A64::Jit *jit64;
  DynarmicCallbacks32 *cb32;
  Dynarmic::A32::Jit *jit32;
  Dynarmic::ExclusiveMonitor *monitor;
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
  return cb->MemoryRead16((u32) pc) >= 0xe800 ? 4 : 2;
}

/*
 * The pc as unicorn reads it: on A32 with the T bit in bit 0.
 */
static u64 pc_value(Dynarmic::A64::Jit *jit) {
  return jit->GetPC();
}

static u64 pc_value(Dynarmic::A32::Jit *jit) {
  return jit->Regs()[15] | ((jit->Cpsr() >> 5) & 1);
}

/*
 * Writes the pc as unicorn does: on A32 its bit 0 sets the T bit.
 */
static void write_pc(Dynarmic::A64::Jit *jit, u64 value) {
  jit->SetPC(value);
}

static void write_pc(Dynarmic::A32::Jit *jit, u64 value) {
  jit->SetCpsr((jit->Cpsr() & ~0x20u) | (u32) ((value & 1) << 5));
  jit->Regs()[15] = (u32) (value & ~1ULL);
}

/*
 * Whether Java wrote the pc in the callbacks since pc_written was cleared: as on unicorn, the instruction they were
 * for then does not run, and the run goes on at the pc written, with its hooks called again if it is that
 * instruction's; else out of any IT block, as unicorn leaves it for a pc a callback wrote.
 */
template <typename Jit>
static bool take_pc_written(Jit *jit, step_state &steps) {
  if(!steps.pc_written) {
    return false;
  }
  steps.pc_written = false;
  if constexpr (std::is_same_v<Jit, Dynarmic::A32::Jit>) {
    if(pc_value(jit) != steps.pc_written_from) {
      jit->SetCpsr(jit->Cpsr() & ~CPSR_IT_MASK);
    }
  }
  return true;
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
 * Runs one instruction, whose code MemoryReadCode then reads even where a hook covers it.
 */
template <typename Jit, typename Callbacks>
static Dynarmic::HaltReason step(Jit *jit, Callbacks *cb) {
  cb->steps.stepping = true;
  Dynarmic::HaltReason hr = jit->Step();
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
 * Records the step about to run, with the registers as the instruction at the pc sees them. Only an A64 instance has a
 * ring: see set_step_ring.
 */
template <typename Jit>
static void record_step(Jit *jit, step_state &steps) {
  if constexpr (std::is_same_v<Jit, Dynarmic::A64::Jit>) {
    read_registers(jit, steps.ring + (size_t) steps.ring_count * STEP_RECORD_WORDS);
    steps.ring_count++;
  }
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
 * ends. See set_step_ring.
 */
template <typename Jit, typename Callbacks>
static void run_steps(JNIEnv *env, Jit *jit, Callbacks *cb) {
  const Dynarmic::HaltReason resume = Dynarmic::HaltReason::CacheInvalidation | STEP_OVER | STEP_CODE | Dynarmic::HaltReason::Step;
  step_state &steps = cb->steps;
  // A run before that a Java exception or a failed assertion ended can leave these set
  steps.stepping = false;
  steps.running = false;
  steps.force_step = false;
  steps.stop = false;
  steps.ring_count = 0;
  steps.recording = false;
  steps.redo = false;
  steps.pc_written = false;
  for(;;) {
    Dynarmic::HaltReason hr;
    u64 pc = current_pc(jit);
    bool hooked = steps.single_step || steps.covers(pc);
    if(hooked && steps.records()) {
      steps.force_step = false;
      record_step(jit, steps);
      steps.recording = true;
      hr = step(jit, cb);
      steps.recording = false;
      if(!Dynarmic::Has(hr, Dynarmic::HaltReason::Step)) { // A halt was pending: the step did not run
        steps.ring_count--;
      }
      if(steps.ring_count == steps.ring_capacity && !steps.flush(env, cb->callback)) {
        return;
      }
    } else if(hooked || steps.force_step || steps.stop) { // A stop that went on is in an IT block, which runs by steps
      steps.force_step = false;
      steps.redo = false;
      bool lifted = false;
      bool moved = false;
      if(hooked && !skipped_by_it(jit)) {
        if(steps.flush(env, cb->callback)) { // The hooks see the steps recorded before this one
          steps.pc_written = false;
          lifted = env->CallBooleanMethod(cb->callback, onStep, (jlong) pc, (jint) instruction_size(cb, jit, pc)) == JNI_TRUE;
          moved = take_pc_written(jit, steps);
        }
        if(env->ExceptionCheck()) {
          return;
        }
      }
      if(moved) { // The instruction does not run: on at the pc written
        if(lifted) {
          breakpoint_stepped(env, cb->callback);
          if(env->ExceptionCheck()) {
            return;
          }
        }
        if(steps.stop) { // No step took the halt of the stop, which takes effect there unless in an IT block
          jit->ClearHalt(EMU_STOP);
          if(!in_it_block(jit)) {
            return;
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
    if(cb->step_over) { // A soft breakpoint the run or the step hit, which Java lifted
      cb->step_over = false;
      // The breakpoint's callback moved the pc, or the code hooks did: the instruction does not run, as for a step
      bool moved = take_pc_written(jit, steps);
      if(!moved && !Dynarmic::Has(hr, ~resume)) {
        pc = current_pc(jit);
        if(steps.covers(pc) && !skipped_by_it(jit)) { // Hooked while stopped at the breakpoint: only the code hooks see it
          env->CallVoidMethod(cb->callback, hookCode, (jlong) pc, (jint) instruction_size(cb, jit, pc));
          moved = take_pc_written(jit, steps);
        }
        if(!moved && !env->ExceptionCheck()) {
          defer_stop_in_it_block(jit, steps);
          hr = step(jit, cb);
        }
      }
      breakpoint_stepped(env, cb->callback);
      if(moved && steps.stop) { // No step took the halt of a stop the code hooks asked for
        jit->ClearHalt(EMU_STOP);
      }
    }
    if(env->ExceptionCheck() || Dynarmic::Has(hr, ~(resume | EMU_STOP))) {
      return;
    }
    if(steps.stop) {
      if(!in_it_block(jit)) {
        return;
      }
    } else if(!Dynarmic::Has(hr, resume) || Dynarmic::Has(hr, EMU_STOP)) {
      return;
    }
  }
}

/*
 * Runs as run_steps, and has Java call the hooks for the steps recorded last before it goes on: when nothing threw, as
 * otherwise the ring is empty.
 */
template <typename Jit, typename Callbacks>
static void run_loop(JNIEnv *env, Jit *jit, Callbacks *cb) {
  run_steps(env, jit, cb);
  if(!env->ExceptionCheck()) {
    cb->steps.flush(env, cb->callback);
  }
}

/*
 * Drops the code translated from the ranges: blocks that run into code the hooks now cover, or that end before code
 * they no longer cover.
 */
template <typename Jit>
static void invalidate_ranges(Jit *jit, const std::vector<std::pair<u64, u64>> &ranges) {
  for(const auto &range : ranges) {
    size_t length = range.second - range.first + 1;
    if(range.first > range.second || length == 0) { // Every address, or all 2^64 of them
      jit->ClearCache();
      return;
    }
    jit->InvalidateCacheRange(range.first, length);
  }
}

template <typename Jit>
static void set_code_ranges(Jit *jit, step_state &steps, std::vector<std::pair<u64, u64>> &ranges) {
  invalidate_ranges(jit, steps.ranges);
  steps.ranges.swap(ranges);
  invalidate_ranges(jit, steps.ranges);
}

/*
 * Installs the step ring, a direct buffer of Java, or takes it away for null: see run_steps. Java installs it while only
 * hooks that just look at the registers cover code, which it calls a ring of steps at a time.
 */
static void set_step_ring(JNIEnv *env, step_state &steps, jobject ring) {
  if(ring) {
    steps.ring = (u64 *) env->GetDirectBufferAddress(ring);
    steps.ring_capacity = (u32) (env->GetDirectBufferCapacity(ring) / (STEP_RECORD_WORDS * sizeof(u64)));
  } else {
    steps.ring = NULL;
    steps.ring_capacity = 0;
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

static void *page_at(t_dynarmic dynarmic, u64 idx) {
  return get_memory_page(idx << DYN_PAGE_BITS, dynarmic->num_page_table_entries, dynarmic->page_table, dynarmic->far_pages);
}

/*
 * Puts the host memory of a page, or with null takes the page out.
 */
static void set_page(t_dynarmic dynarmic, u64 idx, void *addr) {
  if(idx < dynarmic->num_page_table_entries) {
    dynarmic->page_table[idx] = addr;
  } else if(addr) {
    (*dynarmic->far_pages)[idx] = addr;
  } else {
    dynarmic->far_pages->erase(idx);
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

/*
 * Frees the host memory of mapped pages [first, first + count) and takes them out of the page table. Each page has its
 * own host mapping: a page can be unmapped alone, which a mapping of many could not on Windows, where munmap frees a
 * whole mapping, nor on 16K page hosts, where munmap cannot free a 4K page.
 */
static void unmap_pages(t_dynarmic dynarmic, u64 first, u64 count) {
  for(u64 idx = first; idx < first + count; idx++) {
    void *addr = page_at(dynarmic, idx);
    if(munmap(addr, DYN_PAGE_SIZE) != 0) {
      fprintf(stderr, "munmap failed[%s->%s:%d]: addr=%p, errno=%d\n", __FILE__, __func__, __LINE__, addr, errno);
    }
    set_page(dynarmic, idx, NULL);
  }
  dynarmic->mapped_pages -= count;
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
  dynarmic->monitor = new Dynarmic::ExclusiveMonitor(1);
  if(dynarmic->is64Bit) {
    DynarmicCallbacks64 *callbacks = new DynarmicCallbacks64();

    Dynarmic::A64::UserConfig config;
    config.callbacks = callbacks;
    config.tpidrro_el0 = &callbacks->tpidrro_el0;
    config.tpidr_el0 = &callbacks->tpidr_el0;
    config.processor_id = 0;
    config.global_monitor = dynarmic->monitor;
    config.wall_clock_cntpct = true;
//    config.page_table_pointer_mask_bits = DYN_PAGE_BITS;

//    config.unsafe_optimizations = true;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_UnfuseFMA;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_ReducedErrorFP;

    dynarmic->num_page_table_entries = 1ULL << (PAGE_TABLE_ADDRESS_SPACE_BITS - DYN_PAGE_BITS);
    size_t size = dynarmic->num_page_table_entries * sizeof(void*);
    dynarmic->page_table = (void **)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if(dynarmic->page_table == MAP_FAILED) {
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
    config.page_table = dynarmic->page_table;
    config.page_table_address_space_bits = PAGE_TABLE_ADDRESS_SPACE_BITS;
    config.silently_mirror_page_table = false;
    config.absolute_offset_page_table = false;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;

    dynarmic->cb64 = callbacks;
    dynarmic->jit64 = new Dynarmic::A64::Jit(config);
    callbacks->cpu = dynarmic->jit64;
  } else {
    DynarmicCallbacks32 *callbacks = new DynarmicCallbacks32();

    Dynarmic::A32::UserConfig config;
    config.callbacks = callbacks;
    config.coprocessors[15] = callbacks->cp15;
    config.processor_id = 0;
    config.global_monitor = dynarmic->monitor;
    config.always_little_endian = false;
    config.wall_clock_cntpct = true;
//    config.page_table_pointer_mask_bits = DYN_PAGE_BITS;

//    config.unsafe_optimizations = true;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_UnfuseFMA;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_ReducedErrorFP;

    dynarmic->num_page_table_entries = Dynarmic::A32::UserConfig::NUM_PAGE_TABLE_ENTRIES;
    size_t size = dynarmic->num_page_table_entries * sizeof(void*);
    dynarmic->page_table = (void **)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if(dynarmic->page_table == MAP_FAILED) {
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
    config.page_table = reinterpret_cast<std::array<std::uint8_t*, Dynarmic::A32::UserConfig::NUM_PAGE_TABLE_ENTRIES>*>(dynarmic->page_table);
    config.absolute_offset_page_table = false;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;

    dynarmic->cb32 = callbacks;
    dynarmic->jit32 = new Dynarmic::A32::Jit(config);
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
  std::vector<u64> far;
  for(auto &entry : *dynarmic->far_pages) {
    far.push_back(entry.first);
  }
  for(u64 idx : far) {
    unmap_pages(dynarmic, idx, 1);
  }
  for(u64 idx = 0; dynarmic->mapped_pages > 0 && idx < dynarmic->num_page_table_entries; idx++) {
    if(dynarmic->page_table[idx] != NULL) {
      unmap_pages(dynarmic, idx, 1);
    }
  }
  Dynarmic::A64::Jit *jit64 = dynarmic->jit64;
  if(jit64) {
    jit64->ClearCache();
    jit64->Reset();
    delete jit64;
  }
  DynarmicCallbacks64 *cb64 = dynarmic->cb64;
  if(cb64) {
    env->DeleteGlobalRef(cb64->callback);
    cb64->destroy();
  }
  Dynarmic::A32::Jit *jit32 = dynarmic->jit32;
  if(jit32) {
    jit32->ClearCache();
    jit32->Reset();
    delete jit32;
  }
  DynarmicCallbacks32 *cb32 = dynarmic->cb32;
  if(cb32) {
    env->DeleteGlobalRef(cb32->callback);
    cb32->destroy();
  }
  if(munmap(dynarmic->page_table, dynarmic->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, dynarmic->page_table, errno);
  }
  delete dynarmic->far_pages;
  delete dynarmic->monitor;
  free(dynarmic);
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
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_map
 * Signature: (JJJI)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1map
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
  if(!pages_mapped(dynarmic, first, count, false)) {
    fprintf(stderr, "mem_map failed[%s->%s:%d]: address=%p, size=0x%llx, a page is mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
  }
  for(u64 i = 0; i < count; i++) {
    void *addr = mmap(NULL, DYN_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if(addr == MAP_FAILED) {
      fprintf(stderr, "mmap failed[%s->%s:%d]: errno=%d\n", __FILE__, __func__, __LINE__, errno);
      unmap_pages(dynarmic, first, i);
      return 4;
    }
    set_page(dynarmic, first + i, addr);
    dynarmic->mapped_pages++;
  }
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
  // The JIT does not check permissions: only that the pages are mapped
  if(!pages_mapped(dynarmic, (u64) address >> DYN_PAGE_BITS, (u64) size >> DYN_PAGE_BITS, true)) {
    fprintf(stderr, "mem_protect failed[%s->%s:%d]: address=%p, size=0x%llx, a page is not mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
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
//    printf("mem_write address=%p, vaddr=%p, start=%ld, len=%ld, addr=%p, dest=%p\n", (void*)address, (void*)vaddr, start, len, addr, dest);
    memcpy(dest, src, len);
    src += len;
  }
  env->ReleaseByteArrayElements(bytes, data, JNI_ABORT);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    set_code_ranges
 * Signature: (J[J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_set_1code_1ranges
  (JNIEnv *env, jclass clazz, jlong handle, jlongArray ranges) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  std::vector<std::pair<u64, u64>> list;
  jsize length = env->GetArrayLength(ranges);
  jlong *elements = env->GetLongArrayElements(ranges, NULL);
  for(jsize i = 0; i < length; i += 2) { // begin, end pairs
    list.emplace_back((u64) elements[i], (u64) elements[i + 1]);
  }
  env->ReleaseLongArrayElements(ranges, elements, JNI_ABORT);
  if(dynarmic->is64Bit) {
    set_code_ranges(dynarmic->jit64, dynarmic->cb64->steps, list);
  } else {
    set_code_ranges(dynarmic->jit32, dynarmic->cb32->steps, list);
  }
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
  if(!dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "set_step_ring: not 64-bit mode");
    return;
  }
  set_step_ring(env, dynarmic->cb64->steps, ring);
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
  u64 registers[STEP_RECORD_WORDS];
  read_registers(dynarmic->jit64, registers);
  env->SetLongArrayRegion(values, 0, STEP_RECORD_WORDS, (const jlong *) registers);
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
    dynarmic->jit64->InvalidateCacheRange((u64) address, (size_t) size);
  } else {
    dynarmic->jit32->InvalidateCacheRange((u32) address, (size_t) size);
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
  if(dynarmic->is64Bit) {
    step_state &steps = dynarmic->cb64->steps;
    if(!steps.pc_written) {
      steps.pc_written = true;
      steps.pc_written_from = pc_value(dynarmic->jit64);
    }
    write_pc(dynarmic->jit64, (u64) value);
  } else {
    step_state &steps = dynarmic->cb32->steps;
    if(!steps.pc_written) {
      steps.pc_written = true;
      steps.pc_written_from = pc_value(dynarmic->jit32);
    }
    write_pc(dynarmic->jit32, (u64) value);
  }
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
 * Method:    emu_start
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_emu_1start
  (JNIEnv *env, jclass clazz, jlong handle, jlong pc) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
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
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jit->SetPC(pc);
      run_loop(env, jit, dynarmic->cb64);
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
      run_loop(env, jit, dynarmic->cb32);
    } else {
      t_jmp_set = false;
      return 1;
    }
  }
  t_jmp_set = false;
  t_current_dynarmic = NULL;
  return 0;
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
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    t_context64 ctx = (t_context64) context;
    jit->SetSP(ctx->sp);
    jit->SetPC(ctx->pc);
    jit->SetRegisters(ctx->registers);
    jit->SetVectors(ctx->vectors);
    jit->SetFpcr(ctx->fpcr);
    jit->SetFpsr(ctx->fpsr);
    jit->SetPstate(ctx->pstate);

    DynarmicCallbacks64 *cb = dynarmic->cb64;
    cb->tpidr_el0 = ctx->tpidr_el0;
    cb->tpidrro_el0 = ctx->tpidrro_el0;
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    t_context32 ctx = (t_context32) context;
    jit->Regs() = ctx->regs;
    jit->ExtRegs() = ctx->extRegs;
    jit->SetCpsr(ctx->cpsr);
    jit->SetFpscr(ctx->fpscr);

    DynarmicCallbacks32 *cb = dynarmic->cb32;
    cb->cp15.get()->uro = ctx->uro;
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
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    t_context64 ctx = (t_context64) context;
    ctx->sp = jit->GetSP();
    ctx->pc = jit->GetPC();
    ctx->registers = jit->GetRegisters();
    ctx->vectors = jit->GetVectors();
    ctx->fpcr = jit->GetFpcr();
    ctx->fpsr = jit->GetFpsr();
    ctx->pstate = jit->GetPstate();

    DynarmicCallbacks64 *cb = dynarmic->cb64;
    ctx->tpidr_el0 = cb->tpidr_el0;
    ctx->tpidrro_el0 = cb->tpidrro_el0;
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    t_context32 ctx = (t_context32) context;
    ctx->regs = jit->Regs();
    ctx->extRegs = jit->ExtRegs();
    ctx->cpsr = jit->Cpsr();
    ctx->fpscr = jit->Fpscr();

    DynarmicCallbacks32 *cb = dynarmic->cb32;
    ctx->uro = cb->cp15.get()->uro;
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
  long sys_page_size = sysconf(_SC_PAGESIZE);
  size_t pages_per_dyn = DYN_PAGE_SIZE / sys_page_size;
  if(pages_per_dyn == 0) pages_per_dyn = 1;
  uint64_t resident = 0;
  unsigned char vec[16];
  std::vector<void *> pages;
  for(auto &entry : *dynarmic->far_pages) {
    pages.push_back(entry.second);
  }
  for(u64 idx = 0; pages.size() < dynarmic->mapped_pages && idx < dynarmic->num_page_table_entries; idx++) {
    if(dynarmic->page_table[idx] != NULL) {
      pages.push_back(dynarmic->page_table[idx]);
    }
  }
  for(void *page : pages) {
#ifdef __APPLE__
    if(mincore(page, DYN_PAGE_SIZE, reinterpret_cast<char *>(vec)) == 0) {
#else
    if(mincore(page, DYN_PAGE_SIZE, vec) == 0) {
#endif
      for(size_t i = 0; i < pages_per_dyn; i++) {
        if(vec[i] & 1) {
          resident += sys_page_size;
        }
      }
    }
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
  breakPointStepped = env->GetMethodID(cDynarmicCallback, "breakPointStepped", "()V");
  liftSkippedBreakPoint = env->GetMethodID(cDynarmicCallback, "liftSkippedBreakPoint", "(J)Z");
  onStep = env->GetMethodID(cDynarmicCallback, "onStep", "(JI)Z");
  hookCode = env->GetMethodID(cDynarmicCallback, "hookCode", "(JI)V");
  onSteps = env->GetMethodID(cDynarmicCallback, "onSteps", "(I)V");
  handleMemoryReadFailed = env->GetMethodID(cDynarmicCallback, "handleMemoryReadFailed", "(JI)V");
  handleMemoryWriteFailed = env->GetMethodID(cDynarmicCallback, "handleMemoryWriteFailed", "(JI)V");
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
