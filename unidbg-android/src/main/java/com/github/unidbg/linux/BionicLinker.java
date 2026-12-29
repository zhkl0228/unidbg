package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ElfSymbol;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The part of the linker of Android 16 that libc.so depends on since Android 10, as the ld-android.so of a 64-bit process:
 * the globals that the two of them share, and the main thread, which the linker starts before it loads libc.so. libc.so
 * makes the other threads itself, by the layout it finds in the globals. The structures are those of bionic in
 * android-16.0.0_r1.
 */
public class BionicLinker extends VirtualModule<Void> {

    public static final int SDK = 36;

    private static final int PROT = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;

    /**
     * bionic_tcb, the slots at the thread pointer: tls_defines.h
     */
    private static final int SLOTS_BEFORE = 3 * 8; // those with a negative number
    private static final int TLS_SLOT_BIONIC_TLS = -8;
    private static final int TLS_SLOT_DTV = 0;
    private static final int TLS_SLOT_THREAD_ID = 8;

    /**
     * pthread_internal_t: pthread_internal.h
     */
    private static final int THREAD_SIZE = 0x338;
    private static final int THREAD_TID = 0x10;
    private static final int THREAD_CACHED_PID = 0x14;
    private static final int THREAD_ATTR_FLAGS = 0x18;
    private static final int THREAD_SHADOW_CALL_STACK = 0x88;
    private static final int THREAD_STACK_TOP = 0x90;
    private static final int THREAD_MMAP_BASE = 0xa8;
    private static final int THREAD_MMAP_SIZE = 0xb0;
    private static final int THREAD_MMAP_BASE_UNGUARDED = 0xb8;
    private static final int THREAD_MMAP_SIZE_UNGUARDED = 0xc0;
    private static final int THREAD_BIONIC_TLS = 0x2f8;
    private static final int THREAD_ERRNO = 0x300;
    private static final int THREAD_BIONIC_TCB = 0x308;

    private static final int PTHREAD_ATTR_FLAG_INHERIT = 4;

    private static final int BIONIC_TLS_SIZE = 0x2fa8; // bionic_tls.h
    private static final int SHADOW_CALL_STACK_SIZE = 0x2000; // SCS_SIZE, which it is aligned to

    /**
     * libc_shared_globals: bionic_globals.h. Its initial_heap_tagging_level stays M_HEAP_TAGGING_LEVEL_NONE, that of an app
     * which switches the tags of its pointers off: those that malloc gives reach the code of the host too.
     */
    private static final int GLOBALS_SIZE = 0x6e0;
    private static final int GLOBALS_AUXV = 0x418;
    private static final int GLOBALS_STATIC_TLS_LAYOUT = 0x450;
    private static final int GLOBALS_TLS_MODULES = 0x478;
    private static final int GLOBALS_TLS_MODULE_COUNT = 0x4c0;
    private static final int GLOBALS_TLS_MODULE_TABLE = 0x4d0;
    private static final int GLOBALS_INIT_PROGNAME = 0x630;
    private static final int GLOBALS_INIT_ENVIRON = 0x638;

    /**
     * TlsModule and TlsDtv: bionic_elf_tls.h
     */
    private static final int TLS_MODULE_SIZE = 0x40;
    private static final int TLS_DTV_GENERATION = 0x10;

    private final Emulator<?> emulator;
    private UnidbgPointer globals;

    BionicLinker(Emulator<?> emulator) {
        super(emulator, "ld-android.so");
        this.emulator = emulator;
    }

    /**
     * What libdl.so calls when it is not from another library: that finds the functions of unidbg in place of it.
     */
    private static final String[] FUNCTIONS = {
            "dlopen", "android_dlopen_ext", "dlsym", "dlvsym", "dlclose", "dlerror", "dladdr", "dl_iterate_phdr", "android_get_application_target_sdk_version"
    };

    @Override
    protected void onInitialize(Emulator<?> emulator, Void extra, Map<String, UnidbgPointer> symbols) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        for (String function : FUNCTIONS) {
            symbols.put("__loader_" + function, UnidbgPointer.pointer(emulator, emulator.getDlfcn().hook(svcMemory, "libdl.so", function, 0)));
        }
        symbols.put("__loader_shared_globals", svcMemory.registerSvc(new Arm64Svc("__loader_shared_globals") {
            @Override
            public long handle(Emulator<?> emulator) {
                return globals.peer;
            }
        }));
        // A library stays as long as a thread has a destructor of it to call when it exits
        symbols.put("__loader_add_thread_local_dtor", svcMemory.registerSvc(new Arm64Svc("__loader_add_thread_local_dtor") {
            @Override
            public long handle(Emulator<?> emulator) {
                findModule(emulator).addReferenceCount();
                return 0;
            }
        }));
        String removeDestructor = "__loader_remove_thread_local_dtor";
        symbols.put(removeDestructor, UnidbgPointer.pointer(emulator, emulator.getDlfcn().hook(svcMemory, "libdl.so", removeDestructor, 0)));
    }

    private static Module findModule(Emulator<?> emulator) {
        return emulator.getMemory().findModuleByAddress(emulator.getContext().getPointerArg(0).peer);
    }

    /**
     * Called once the libraries that start with the process are relocated, before their init functions run.
     *
     * @param arguments what the kernel leaves on the stack: argc, argv, envp, and auxv
     * @param segments  the thread local variables of the program and the libraries
     * @param end       the size of what is behind the thread pointer with them
     * @return the thread pointer of the main thread
     */
    UnidbgPointer startMainThread(UnidbgPointer arguments, List<ThreadLocals.Segment> segments, long end) {
        Memory memory = emulator.getMemory();
        long alignment = 16;
        for (ThreadLocals.Segment segment : segments) {
            alignment = Math.max(alignment, segment.alignment);
        }
        long pointerOffset = ARM.alignSize(SLOTS_BEFORE, alignment);
        long bionicTlsOffset = ARM.alignSize(pointerOffset + end, 16);
        long size = ARM.alignSize(bionicTlsOffset + BIONIC_TLS_SIZE, alignment);
        UnidbgPointer staticTls = memory.mmap((int) size, PROT);
        UnidbgPointer threadPointer = staticTls.share(pointerOffset, 0);

        UnidbgPointer block = memory.mmap(SHADOW_CALL_STACK_SIZE * 2 + GLOBALS_SIZE + THREAD_SIZE + TLS_DTV_GENERATION + 8 + TLS_MODULE_SIZE * segments.size(), PROT);
        UnidbgPointer shadowCallStack = UnidbgPointer.pointer(emulator, ARM.alignSize(block.peer, SHADOW_CALL_STACK_SIZE));
        this.globals = Objects.requireNonNull(shadowCallStack).share(SHADOW_CALL_STACK_SIZE, 0);
        UnidbgPointer thread = globals.share(GLOBALS_SIZE, 0);
        UnidbgPointer dtv = thread.share(THREAD_SIZE, 0); // which stays empty, as ThreadLocals has the variables of the libraries loaded later
        UnidbgPointer modules = dtv.share(TLS_DTV_GENERATION + 8, 0);

        writeGlobals(arguments, segments, modules, size, alignment, pointerOffset, bionicTlsOffset);

        UnidbgPointer bionicTls = staticTls.share(bionicTlsOffset, 0);
        thread.setInt(THREAD_TID, emulator.getPid());
        thread.setInt(THREAD_CACHED_PID, emulator.getPid());
        thread.setInt(THREAD_ATTR_FLAGS, PTHREAD_ATTR_FLAG_INHERIT);
        thread.setPointer(THREAD_SHADOW_CALL_STACK, shadowCallStack);
        thread.setPointer(THREAD_STACK_TOP, arguments);
        thread.setPointer(THREAD_MMAP_BASE, staticTls);
        thread.setLong(THREAD_MMAP_SIZE, staticTls.getSize());
        thread.setPointer(THREAD_MMAP_BASE_UNGUARDED, staticTls);
        thread.setLong(THREAD_MMAP_SIZE_UNGUARDED, staticTls.getSize());
        thread.setPointer(THREAD_BIONIC_TLS, bionicTls);
        thread.setPointer(THREAD_BIONIC_TCB, threadPointer.share(-SLOTS_BEFORE, 0));

        threadPointer.share(TLS_SLOT_BIONIC_TLS, 0).setPointer(0, bionicTls);
        threadPointer.setPointer(TLS_SLOT_DTV, dtv.share(TLS_DTV_GENERATION, 0));
        threadPointer.setPointer(TLS_SLOT_THREAD_ID, thread);
        for (ThreadLocals.Segment segment : segments) {
            segment.initialize(threadPointer.share(segment.threadOffset, 0));
        }
        emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_X18, shadowCallStack.peer);
        return threadPointer;
    }

    private void writeGlobals(UnidbgPointer arguments, List<ThreadLocals.Segment> segments, UnidbgPointer modules,
                              long size, long alignment, long pointerOffset, long bionicTlsOffset) {
        globals.setPointer(GLOBALS_AUXV, arguments.getPointer(24));
        globals.setPointer(GLOBALS_INIT_PROGNAME, arguments.getPointer(8).getPointer(0));
        globals.setPointer(GLOBALS_INIT_ENVIRON, arguments.getPointer(16));

        long programOffset = -1; // SIZE_MAX without one
        for (int i = 0; i < segments.size(); i++) {
            ThreadLocals.Segment segment = segments.get(i);
            Pointer module = modules.share((long) i * TLS_MODULE_SIZE);
            module.setLong(0, segment.size);
            module.setLong(8, segment.alignment);
            module.setPointer(24, segment.image);
            module.setLong(32, segment.imageSize);
            module.setLong(40, pointerOffset + segment.threadOffset);
            module.setLong(48, i + 2); // first_generation, which each one adds 1 to
            if (segment.isProgram()) {
                programOffset = pointerOffset + segment.threadOffset;
            }
        }

        Pointer layout = globals.share(GLOBALS_STATIC_TLS_LAYOUT);
        layout.setLong(0, size);
        layout.setLong(8, alignment);
        layout.setLong(16, pointerOffset - SLOTS_BEFORE);
        layout.setLong(24, bionicTlsOffset);
        layout.setLong(32, programOffset);
        globals.setLong(GLOBALS_TLS_MODULES, segments.size() + 1);
        globals.setLong(GLOBALS_TLS_MODULE_COUNT, segments.size());
        globals.setLong(GLOBALS_TLS_MODULE_COUNT + 8, segments.size()); // all of them start with the process
        globals.setPointer(GLOBALS_TLS_MODULE_TABLE, modules);
    }

    private static final long PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP = 0x4000;

    /**
     * Called when the process ends: exit has locked a mutex, which keeps other threads from calling it too.
     * Here the memory stays for what is called or run next, which may exit from another thread. After vfork it is that of
     * the parent, whose next child would wait for the mutex when it exits, on a device too.
     */
    final void onExit() {
        LinuxModule libc = (LinuxModule) emulator.getMemory().findModule("libc.so");
        if (libc == null) { // which a static program does without
            return;
        }
        try {
            ElfSymbol mutex = libc.elfFile.getSymbolTableSection().getELFSymbolByName("_ZL12g_exit_mutex");
            Pointer pointer = UnidbgPointer.pointer(emulator, new LinuxSymbol(libc, mutex).getAddress());
            Objects.requireNonNull(pointer).setLong(0, PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP); // its state and owner
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @return where the thread has its errno
     */
    public static Pointer getErrno(Pointer threadPointer) {
        return threadPointer.getPointer(TLS_SLOT_THREAD_ID).share(THREAD_ERRNO);
    }

}
