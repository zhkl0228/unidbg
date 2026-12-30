package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.InitCalls;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.BionicLinker;
import com.github.unidbg.linux.DynamicLinker;
import com.github.unidbg.linux.LinkerException;
import com.github.unidbg.linux.LinuxModule;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.Dlfcn;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The functions of libdl.so and libdl_android.so, which the linker of Android implements. The subclasses have the instructions
 * for them.
 */
abstract class AndroidLD extends Dlfcn {

    private static final Logger log = LoggerFactory.getLogger(AndroidLD.class);

    interface Function {
        long call(Emulator<?> emulator);
    }

    /**
     * Has native code call other functions before it returns.
     */
    interface CallingFunction {
        /**
         * @return what the function returns after the calls
         */
        long call(Emulator<?> emulator, Calls calls);
    }

    /**
     * Functions to call one after the other, which are on the stack for that: up to three arguments and the address. The
     * last entry has no address, and the result in place of the first argument.
     */
    static final class Calls {

        private static final int SIZE = 4;

        private final List<long[]> calls = new ArrayList<>();

        void add(long function, Number... arguments) {
            long[] call = new long[SIZE];
            for (int i = 0; i < arguments.length; i++) {
                call[i] = arguments[i].longValue();
            }
            call[SIZE - 1] = function;
            calls.add(call);
        }

        private void push(Emulator<?> emulator) {
            int pointerSize = emulator.getPointerSize();
            UnidbgPointer pointer = allocateStack(emulator, (long) calls.size() * SIZE * pointerSize);
            for (long[] call : calls) {
                for (long value : call) {
                    pointer.setPointer(0, UnidbgPointer.pointer(emulator, value));
                    pointer = pointer.share(pointerSize, 0);
                }
            }
        }
    }

    /**
     * @param size a multiple of 16, what the stack pointer has to be
     */
    private static UnidbgPointer allocateStack(Emulator<?> emulator, long size) {
        UnidbgPointer sp = emulator.getContext().getStackPointer();
        sp = sp.share(-size, 0);
        emulator.getBackend().reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP, sp.peer);
        return sp;
    }

    static long call(Emulator<?> emulator, CallingFunction function) {
        Calls calls = new Calls();
        long result = function.call(emulator, calls);
        calls.add(0, result);
        calls.push(emulator);
        return result;
    }

    private static final class ActionFunction implements Function {
        private final Map<Integer, Consumer<Calls>> actions = new HashMap<>();
        private int last;
        @Override
        public long call(Emulator<?> emulator) {
            Calls calls = new Calls();
            actions.remove(emulator.getContext().getIntArg(0)).accept(calls);
            calls.push(emulator);
            return 0;
        }
    }

    private final ActionFunction actionFunction = new ActionFunction();
    private UnidbgPointer actionPointer;

    /**
     * Adds something to do here when its turn has come, which may give more to call right after it.
     */
    private void addAction(Calls calls, Consumer<Calls> action) {
        if (actionPointer == null) {
            actionPointer = svcMemory.registerSvc(createSvc(actionFunction));
        }
        actionFunction.actions.put(++actionFunction.last, action);
        calls.add(actionPointer.peer, actionFunction.last);
    }

    private final SvcMemory svcMemory;

    AndroidLD(SvcMemory svcMemory) {
        super(svcMemory);
        this.svcMemory = svcMemory;
    }

    abstract Svc createSvc(Function function);

    /**
     * A function that does nothing, without a call of Java.
     */
    abstract Svc createEmptyFunction(String name);

    /**
     * @param untilResult whether the first function that does not return 0 is the last one, whose result it returns
     */
    abstract Svc createCallingSvc(String name, CallingFunction function, boolean untilResult);

    @Override
    public final long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
        boolean linker = BionicLinker.NAME.equals(libraryName); // whose functions get the caller of those in libdl.so
        if (!linker && !"libdl.so".equals(libraryName) && !"libdl_android.so".equals(libraryName)) {
            return 0;
        }
        if (log.isDebugEnabled()) {
            log.debug("link {}, old=0x{}", symbolName, Long.toHexString(old));
        }
        Svc svc = createSvc(symbolName, linker);
        return svc == null ? 0 : svcMemory.registerSvc(svc).peer;
    }

    private Svc createSvc(String symbolName, boolean linker) {
        switch (symbolName) {
            case "dl_iterate_phdr":
                return createCallingSvc(symbolName, this::dl_iterate_phdr, true);
            case "dlerror":
                return createSvc(emulator -> takeError());
            case "dlclose":
                return createCallingSvc(symbolName, this::dlclose, false);
            case "remove_thread_local_dtor":
                return createCallingSvc(symbolName, this::removeThreadLocalDestructor, false);
            case "dlopen":
                return createCallingSvc(symbolName, (emulator, calls) -> dlopen(emulator, calls, null, getCaller(emulator, linker, 2)), false);
            case "android_dlopen_ext":
                return createCallingSvc(symbolName, (emulator, calls) -> dlopen(emulator, calls, emulator.getContext().getPointerArg(2), getCaller(emulator, linker, 3)), false);
            case "dladdr":
                return createSvc(AndroidLD::dladdr);
            case "dlsym":
                return createSvc(emulator -> dlsym(emulator, null, getCaller(emulator, linker, 2)));
            case "dlvsym":
                return createSvc(emulator -> dlsym(emulator, getString(emulator.getContext(), 2), getCaller(emulator, linker, 3)));
            case "dl_unwind_find_exidx":
                return createSvc(AndroidLD::dl_unwind_find_exidx);
            case "__tls_get_addr": // of libc.so, since Android 10
                return createSvc(emulator -> ((AndroidElfLoader) emulator.getMemory()).getThreadLocals().getAddress(emulator.getContext().getPointerArg(0)));
            case "__aeabi_read_tp": // of libc.so too, 32-bit code finds the thread pointer with it
                return createSvc(emulator -> emulator.getBackend().reg_read(ArmConst.UC_ARM_REG_C13_C0_3).longValue());
            case "android_get_application_target_sdk_version":
                return createSvc(this::getTargetSdk);
            case "android_set_application_target_sdk_version":
                return createSvc(this::setTargetSdk);
            case "android_get_LD_LIBRARY_PATH":
                return createSvc(AndroidLD::getLibraryPath);
            case "android_get_exported_namespace":
                return createSvc(emulator -> getLinker(emulator).getSystemNamespace());
            case "android_create_namespace":
                return createSvc(AndroidLD::createNamespace);
            case "android_link_namespaces":
                return createSvc(AndroidLD::linkNamespaces);
            case "android_handle_signal": // of a fault that has to do with the pages of a library
                return createSvc(emulator -> 0);
            case "__cfi_slowpath": // Control flow integrity: whether a function of another library may be called there
            case "__cfi_slowpath_diag":
                return createEmptyFunction(symbolName);
            default:
                return null;
        }
    }

    private static long createNamespace(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(0).getString(0);
        String libraryPath = getString(context, 1), defaultPath = getString(context, 2), permittedPath = getString(context, 4);
        log.debug("android_create_namespace name={}, libraryPath={}, defaultPath={}, permittedPath={}", name, libraryPath, defaultPath, permittedPath);
        return getLinker(emulator).createNamespace(name, libraryPath, defaultPath, context.getLongArg(3), permittedPath);
    }

    private static String getString(RegisterContext context, int index) {
        Pointer pointer = context.getPointerArg(index);
        return pointer == null ? null : pointer.getString(0);
    }

    private static long linkNamespaces(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String libraries = context.getPointerArg(2).getString(0);
        log.debug("android_link_namespaces from={}, to={}, libraries={}", context.getIntArg(0), context.getIntArg(1), libraries);
        getLinker(emulator).linkNamespaces(context.getIntArg(0), context.getIntArg(1), libraries);
        return 1;
    }

    private int targetSdk; // 0 until the guest sets it

    private long setTargetSdk(Emulator<?> emulator) {
        targetSdk = emulator.getContext().getIntArg(0);
        return 0;
    }

    /**
     * There are no other directories than those of the {@link com.github.unidbg.LibraryResolver}.
     */
    private static long getLibraryPath(Emulator<?> emulator) {
        emulator.getContext().getPointerArg(0).setString(0, "");
        return 0;
    }

    /**
     * An app that targets the version it runs on gets everything that the libraries do for such. Those of the older ones do not
     * look at it.
     */
    private long getTargetSdk(Emulator<?> emulator) {
        if (targetSdk != 0) {
            return targetSdk;
        }
        int sdk = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk();
        return sdk == BionicLinker.SDK ? sdk : 0;
    }

    private static DynamicLinker getLinker(Emulator<?> emulator) {
        return ((AndroidElfLoader) emulator.getMemory()).getDynamicLinker();
    }

    /**
     * @param linker whether it is the function of the linker, which gets the caller as an argument
     * @param index  of that argument
     */
    private static long getCaller(Emulator<?> emulator, boolean linker, int index) {
        RegisterContext context = emulator.getContext();
        return linker ? context.getLongArg(index) : context.getLR();
    }

    /**
     * @param info android_dlextinfo, null for none
     */
    private long dlopen(Emulator<?> emulator, Calls calls, Pointer info, long caller) {
        RegisterContext context = emulator.getContext();
        Pointer path = context.getPointerArg(0);
        int flags = context.getIntArg(1);

        String filename;
        if (path == null) {
            Module module = emulator.getMemory().findModuleByAddress(caller);
            if (module == null) {
                throw new UnsupportedOperationException();
            }
            filename = module.name;
        } else {
            filename = path.getString(0);
        }
        log.debug("dlopen filename={}, flags={}, LR={}", filename, flags, context.getLRPointer());

        LinuxModule module;
        try {
            module = getLinker(emulator).open(filename, flags, info, caller);
        } catch (LinkerException e) {
            if ("libnetd_client.so".equals(filename)) {
                log.debug("dlopen failed: {}", e.getMessage());
            } else {
                log.info("dlopen failed: {}, LR={}", e.getMessage(), context.getLRPointer());
            }
            setError("dlopen failed: " + e.getMessage());
            return 0;
        }

        clearError();
        addNotifier(emulator, calls);
        addNext(emulator, module.takeInitCalls(emulator), calls);
        long listener = ((AndroidElfLoader) emulator.getMemory()).getOpenListener();
        if (listener != 0) {
            calls.add(listener, UnidbgPointer.nativeValue(path), module.base);
        }
        return module.base;
    }

    private static void addNotifier(Emulator<?> emulator, Calls calls) {
        long notifier = ((AndroidElfLoader) emulator.getMemory()).getNotifier();
        if (notifier != 0) {
            calls.add(notifier);
        }
    }

    private void addNext(Emulator<?> emulator, InitCalls functions, Calls calls) {
        long address = functions.next();
        if (address != 0) {
            log.debug("CallInitFunction: 0x{}", Long.toHexString(address));
            calls.add(address, ((AndroidElfLoader) emulator.getMemory()).getInitArguments());
            addAction(calls, next -> addNext(emulator, functions, next));
        }
    }

    private long dlclose(Emulator<?> emulator, Calls calls) {
        long handle = UnidbgPointer.nativeValue(emulator.getContext().getPointerArg(0));
        log.debug("dlclose handle=0x{}", Long.toHexString(handle));
        if (release(emulator, handle, calls)) {
            return 0;
        } else {
            setError("dlclose failed: invalid handle: 0x" + Long.toHexString(handle));
            return -1;
        }
    }

    private boolean release(Emulator<?> emulator, long handle, Calls calls) {
        List<LinuxModule> unused = getLinker(emulator).release(handle);
        if (unused == null) {
            return false;
        }
        for (LinuxModule module : unused) {
            for (long address : module.takeFiniAddresses(emulator)) {
                calls.add(address);
            }
        }
        addAction(calls, next -> { // once all their destructors have run
            unused.forEach(getLinker(emulator)::unload);
            addNotifier(emulator, next);
        });
        return true;
    }

    /**
     * A library stays as long as a thread has a destructor of it to call when it exits.
     */
    private long removeThreadLocalDestructor(Emulator<?> emulator, Calls calls) {
        release(emulator, emulator.getMemory().findModuleByAddress(emulator.getContext().getPointerArg(0).peer).base, calls);
        return 0;
    }

    /**
     * @param version null for the default one
     */
    private long dlsym(Emulator<?> emulator, String version, long caller) {
        RegisterContext context = emulator.getContext();
        long handle = UnidbgPointer.nativeValue(context.getPointerArg(0));
        if (handle == 0 && emulator.is32Bit()) { // RTLD_DEFAULT is -1 there
            setError("dlsym library handle is null");
            return 0;
        }
        String symbolName = context.getPointerArg(1).getString(0);
        log.debug("dlsym handle=0x{}, symbol={}, LR={}", Long.toHexString(handle), symbolName, context.getLRPointer());
        Symbol symbol = getLinker(emulator).findSymbol(handle, symbolName, version, caller);
        if (symbol == null) {
            log.info("Find symbol \"{}\" failed: version={}, handle=0x{}, LR={}", symbolName, version, Long.toHexString(handle), context.getLRPointer());
            setError("undefined symbol: " + symbolName + (version == null ? "" : ", version " + version));
            return 0;
        }
        clearError();
        return symbol.getAddress();
    }

    private static long dladdr(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        long address = UnidbgPointer.nativeValue(context.getPointerArg(0));
        Pointer info = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("dladdr addr=0x{}, info={}, LR={}", Long.toHexString(address), info, context.getLRPointer());
        }
        LinuxModule module = (LinuxModule) emulator.getMemory().findModuleByAddress(address);
        if (module == null) {
            return 0;
        }

        Symbol symbol = module.findClosestSymbolByAddress(address, true);
        SvcMemory svcMemory = emulator.getSvcMemory();
        int size = emulator.getPointerSize();
        info.setPointer(0, module.createPathMemory(emulator)); // dli_fname
        info.setPointer(size, UnidbgPointer.pointer(emulator, module.getBaseHeader())); // dli_fbase
        info.setPointer(size * 2L, symbol == null ? null : symbol.createNameMemory(svcMemory)); // dli_sname
        info.setPointer(size * 3L, symbol == null ? null : UnidbgPointer.pointer(emulator, symbol.getAddress())); // dli_saddr
        return 1;
    }

    private static long dl_unwind_find_exidx(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.info("dl_unwind_find_exidx pc={}, pcount={}", context.getPointerArg(0), context.getPointerArg(1));
        return 0;
    }

    private static final int ANDROID_11 = 30;

    private long dl_iterate_phdr(Emulator<?> emulator, Calls calls) {
        RegisterContext context = emulator.getContext();
        long callback = context.getLongArg(0), data = context.getLongArg(1);

        List<LinuxModule> modules = new ArrayList<>();
        for (Module module : emulator.getMemory().getLoadedModules()) {
            LinuxModule linuxModule = (LinuxModule) module;
            if (linuxModule.elfFile != null) {
                modules.add(linuxModule);
            }
        }

        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        boolean extended = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk() >= ANDROID_11;
        int pointerSize = emulator.getPointerSize();
        int size = extended ? 64 : pointerSize * 4; // struct dl_phdr_info, with dlpi_phnum as the last field at first
        UnidbgPointer info = allocateStack(emulator, (long) size * modules.size());
        log.debug("dl_iterate_phdr callback=0x{}, data=0x{}, size={}, info={}", Long.toHexString(callback), Long.toHexString(data), modules.size(), info);
        for (LinuxModule module : modules) {
            info.setPointer(0, UnidbgPointer.pointer(emulator, module.base)); // dlpi_addr, what is added to the addresses in the file
            info.setPointer(pointerSize, module.createPathMemory(emulator)); // dlpi_name
            info.setPointer(pointerSize * 2L, UnidbgPointer.pointer(emulator, module.getHeadersAddress())); // dlpi_phdr
            info.setShort(pointerSize * 3L, module.elfFile.num_ph); // dlpi_phnum
            if (extended) { // for 64-bit code only
                info.setLong(32, loader.getLoads()); // dlpi_adds
                info.setLong(40, loader.getUnloads()); // dlpi_subs
                module.writeThreadLocals(info.share(48, 0));
            }
            calls.add(callback, info.peer, size, data);
            info = info.share(size, 0);
        }
        return 0;
    }

}
