#include <array>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <string>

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
static jmethodID handleInterpreterFallback = NULL;
static jmethodID handleExceptionRaised = NULL;
static jmethodID breakPointStepped = NULL;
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

    void InterpreterFallback(u32 pc, std::size_t num_instructions) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        env->CallBooleanMethod(callback, handleInterpreterFallback, pc, num_instructions);
        cpu->HaltExecution();
        cachedJVM->DetachCurrentThread();
        std::optional<std::uint32_t> code = MemoryReadCode(pc);
        if(code) {
            fprintf(stderr, "Unicorn fallback @ 0x%x for %lu instructions (instr = 0x%08X)", pc, num_instructions, *code);
        }
        abort();
    }

    void ExceptionRaised(u32 pc, Dynarmic::A32::Exception exception) override {
        bool isBkpt = exception == Dynarmic::A32::Exception::Breakpoint;
        if(!isBkpt) {
            std::optional<std::uint32_t> code = MemoryReadCode(pc);
            if(code) {
                printf("ExceptionRaised[%s->%s:%d]: pc=0x%x, exception=%d, code=0x%08X\n", __FILE__, __func__, __LINE__, pc, exception, *code);
            }
        }
        // The PC is after the BKPT: the hooks see it at the BKPT, as on A64
        u32 next = cpu->Regs()[15];
        if(isBkpt) {
            cpu->Regs()[15] = pc;
        }
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        bool breakpoint = env->CallBooleanMethod(callback, handleExceptionRaised, pc, exception) == JNI_TRUE;
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
        if(!isBkpt) {
            abort();
        }
        if(breakpoint) { // The PC is at the instruction under the breakpoint, which run_loop steps
            step_over = true;
            cpu->HaltExecution(STEP_OVER);
        } else if(cpu->Regs()[15] == pc) { // A BKPT of the guest's own: on after it, unless the hooks moved the PC
            cpu->Regs()[15] = next;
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

    void InterpreterFallback(u64 pc, std::size_t num_instructions) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        env->CallBooleanMethod(callback, handleInterpreterFallback, pc, num_instructions);
        cpu->HaltExecution();
        cachedJVM->DetachCurrentThread();
        std::optional<std::uint32_t> code = MemoryReadCode(pc);
        if(code) {
            fprintf(stderr, "Unicorn fallback @ 0x%llx for %lu instructions (instr = 0x%08X)", pc, num_instructions, *code);
        }
        abort();
    }

    void ExceptionRaised(u64 pc, Dynarmic::A64::Exception exception) override {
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
        if(!isBrk) {
            std::optional<std::uint32_t> code = MemoryReadCode(pc);
            if(code) {
                printf("ExceptionRaised[%s->%s:%d]: pc=0x%llx, exception=%d, code=0x%08X\n", __FILE__, __func__, __LINE__, pc, exception, *code);
            }
        }
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        bool breakpoint = env->CallBooleanMethod(callback, handleExceptionRaised, pc, exception) == JNI_TRUE;
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
        if(!isBrk) {
            abort();
        }
        if(breakpoint) { // The PC is at the instruction under the breakpoint, which run_loop steps
            step_over = true;
            cpu->HaltExecution(STEP_OVER);
        }
    }

    void CallSVC(u32 swi) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        env->CallVoidMethod(callback, callSVC, cpu->GetPC(), swi);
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
/*
 * Runs until a halt other than the two the run goes on after: a cache invalidation, which Run has done by its return,
 * and the step over a soft breakpoint. That runs the instruction under the breakpoint alone, by a step, then has Java
 * put the breakpoint back: when the run stops first, the breakpoint goes back before the instruction.
 */
template <typename Jit, typename Callbacks>
static void run_loop(JNIEnv *env, Jit *jit, Callbacks *cb) {
  const Dynarmic::HaltReason resume = Dynarmic::HaltReason::CacheInvalidation | STEP_OVER | Dynarmic::HaltReason::Step;
  for(;;) {
    Dynarmic::HaltReason hr = jit->Run();
    if(cb->step_over) {
      cb->step_over = false;
      if(!Dynarmic::Has(hr, ~resume)) {
        hr = jit->Step();
      }
      // Java code is not run with an exception pending: one from the step is thrown again after
      jthrowable pending = env->ExceptionOccurred();
      env->ExceptionClear();
      env->CallVoidMethod(cb->callback, breakPointStepped);
      if(pending) {
        env->Throw(pending);
      }
    }
    if(!Dynarmic::Has(hr, resume) || Dynarmic::Has(hr, ~resume)) {
      return;
    }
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
    return -1;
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
  }
  return NULL;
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
      if(pc & 1) {
        jit->SetCpsr(0x00000030); // Thumb user mode
      } else {
        jit->SetCpsr(0x000001d0); // Arm user mode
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
      jit->HaltExecution();
    } else {
      return 1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      jit->HaltExecution();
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
  handleInterpreterFallback = env->GetMethodID(cDynarmicCallback, "handleInterpreterFallback", "(JI)Z");
  handleExceptionRaised = env->GetMethodID(cDynarmicCallback, "handleExceptionRaised", "(JI)Z");
  breakPointStepped = env->GetMethodID(cDynarmicCallback, "breakPointStepped", "()V");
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
