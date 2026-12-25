package com.github.unidbg.linux.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.BionicLinker;
import com.github.unidbg.linux.LinuxModule;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.Dlfcn;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ElfDynamicStructure;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The functions of libdl.so, which the linker of Android implements. The subclasses have the instructions for them.
 */
abstract class AndroidLD extends Dlfcn {

    private static final Logger log = LoggerFactory.getLogger(AndroidLD.class);

    interface Function {
        long call(Emulator<?> emulator);
    }

    AndroidLD(SvcMemory svcMemory) {
        super(svcMemory);
    }

    abstract Svc createSvc(Function function);

    /**
     * After the function there are addresses on the stack to call one after the other, a zero, and the value to return.
     */
    abstract Svc createDlopenSvc(Function function);

    /**
     * After {@link PhdrIterator#start} there are groups of a callback and its three arguments on the stack, and a zero.
     * They are called until one does not return 0, then comes {@link PhdrIterator#finish}.
     */
    abstract Svc createIterateSvc(PhdrIterator iterator);

    @Override
    public final long hook(SvcMemory svcMemory, String libraryName, String symbolName, long old) {
        if (!"libdl.so".equals(libraryName)) {
            return 0;
        }
        if (log.isDebugEnabled()) {
            log.debug("link {}, old=0x{}", symbolName, Long.toHexString(old));
        }
        Svc svc = createSvc(symbolName);
        return svc == null ? 0 : svcMemory.registerSvc(svc).peer;
    }

    private Svc createSvc(String symbolName) {
        switch (symbolName) {
            case "dl_iterate_phdr":
                return createIterateSvc(new PhdrIterator());
            case "dlerror":
                return createSvc(emulator -> error.getByte(0) == 0 ? 0 : error.peer);
            case "dlclose":
                return createSvc(this::dlclose);
            case "dlopen":
                return createDlopenSvc(this::dlopen);
            case "dladdr":
                return createSvc(AndroidLD::dladdr);
            case "dlsym":
            case "dlvsym": // unidbg does not tell the versions of a symbol apart
                return createSvc(this::dlsym);
            case "dl_unwind_find_exidx":
                return createSvc(AndroidLD::dl_unwind_find_exidx);
            case "__tls_get_addr": // of libc.so, since Android 10
                return createSvc(emulator -> ((AndroidElfLoader) emulator.getMemory()).getThreadLocals().getAddress(emulator.getContext().getPointerArg(0)));
            case "__aeabi_read_tp": // of libc.so too, 32-bit code finds the thread pointer with it
                return createSvc(emulator -> emulator.getBackend().reg_read(ArmConst.UC_ARM_REG_C13_C0_3).longValue());
            case "android_get_application_target_sdk_version":
                return createSvc(AndroidLD::getTargetSdk);
            default:
                return null;
        }
    }

    /**
     * An app that targets the version it runs on gets everything that the libraries do for such. Those of the older ones do not
     * look at it.
     */
    private static long getTargetSdk(Emulator<?> emulator) {
        int sdk = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk();
        return sdk == BionicLinker.SDK ? sdk : 0;
    }

    private static UnidbgPointer push(Emulator<?> emulator, UnidbgPointer sp, Pointer value) {
        sp = sp.share(-emulator.getPointerSize(), 0);
        sp.setPointer(0, value);
        return sp;
    }

    private static void setStackPointer(Emulator<?> emulator, UnidbgPointer sp) {
        emulator.getBackend().reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP, sp.peer);
    }

    private long dlopen(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Memory memory = emulator.getMemory();
        Pointer path = context.getPointerArg(0);
        int flags = context.getIntArg(1);

        String filename;
        if (path == null) {
            Module caller = memory.findModuleByAddress(context.getLR());
            if (caller == null) {
                throw new UnsupportedOperationException();
            }
            filename = caller.name;
        } else {
            filename = path.getString(0);
        }
        if (log.isDebugEnabled()) {
            log.debug("dlopen filename={}, flags={}, LR={}", filename, flags, context.getLRPointer());
        }

        UnidbgPointer sp = context.getStackPointer();
        LinuxModule module = (LinuxModule) memory.dlopen(filename, false);
        if (module == null) {
            if (!"libnetd_client.so".equals(filename)) {
                log.info("dlopen failed: {}, LR={}", filename, context.getLRPointer());
            } else if (log.isDebugEnabled()) {
                log.debug("dlopen failed: {}", filename);
            }
            error.setString(0, "Resolve library " + filename + " failed");
            sp = push(emulator, sp, null); // return value
            sp = push(emulator, sp, null); // NULL-terminated
            setStackPointer(emulator, sp);
            return 0;
        }

        clearError();
        sp = push(emulator, sp, UnidbgPointer.pointer(emulator, module.base)); // return value
        sp = push(emulator, sp, null); // NULL-terminated
        List<Long> initAddresses = module.takeInitAddresses(emulator);
        Collections.reverse(initAddresses); // the last one pushed is the first one called
        for (long initAddress : initAddresses) {
            if (log.isDebugEnabled()) {
                log.debug("[{}]PushInitFunction: 0x{}", module.name, Long.toHexString(initAddress));
            }
            sp = push(emulator, sp, UnidbgPointer.pointer(emulator, initAddress));
        }
        setStackPointer(emulator, sp);
        return module.base;
    }

    private long dlclose(Emulator<?> emulator) {
        long handle = UnidbgPointer.nativeValue(emulator.getContext().getPointerArg(0));
        if (log.isDebugEnabled()) {
            log.debug("dlclose handle=0x{}", Long.toHexString(handle));
        }
        if (emulator.getMemory().dlclose(handle)) {
            return 0;
        } else {
            error.setString(0, "dlclose 0x" + Long.toHexString(handle) + " failed");
            return -1;
        }
    }

    private long dlsym(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        long handle = UnidbgPointer.nativeValue(context.getPointerArg(0));
        String symbolName = context.getPointerArg(1).getString(0);
        if (log.isDebugEnabled()) {
            log.debug("dlsym handle=0x{}, symbol={}, LR={}", Long.toHexString(handle), symbolName, context.getLRPointer());
        }
        return dlsym(emulator, handle, symbolName);
    }

    private static long dladdr(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        long address = UnidbgPointer.nativeValue(context.getPointerArg(0));
        Pointer info = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("dladdr addr=0x{}, info={}, LR={}", Long.toHexString(address), info, context.getLRPointer());
        }
        Module module = emulator.getMemory().findModuleByAddress(address);
        if (module == null) {
            return 0;
        }

        Symbol symbol = module.findClosestSymbolByAddress(address, true);
        SvcMemory svcMemory = emulator.getSvcMemory();
        int size = emulator.getPointerSize();
        info.setPointer(0, module.createPathMemory(svcMemory)); // dli_fname
        info.setPointer(size, UnidbgPointer.pointer(emulator, module.base)); // dli_fbase
        info.setPointer(size * 2L, symbol == null ? null : symbol.createNameMemory(svcMemory)); // dli_sname
        info.setPointer(size * 3L, symbol == null ? null : UnidbgPointer.pointer(emulator, symbol.getAddress())); // dli_saddr
        return 1;
    }

    private static long dl_unwind_find_exidx(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.info("dl_unwind_find_exidx pc={}, pcount={}", context.getPointerArg(0), context.getPointerArg(1));
        return 0;
    }

    static class PhdrIterator {

        private MemoryBlock block;

        long start(Emulator<?> emulator) {
            if (block != null) {
                throw new IllegalStateException();
            }

            RegisterContext context = emulator.getContext();
            UnidbgPointer cb = context.getPointerArg(0);
            UnidbgPointer data = context.getPointerArg(1);

            List<LinuxModule> list = new ArrayList<>();
            for (Module module : emulator.getMemory().getLoadedModules()) {
                LinuxModule lm = (LinuxModule) module;
                if (lm.elfFile != null) {
                    list.add(lm);
                }
            }
            Collections.reverse(list);

            int pointerSize = emulator.getPointerSize();
            int size = pointerSize * 4; // struct dl_phdr_info, with dlpi_phnum as the last field
            block = emulator.getMemory().malloc(size * list.size(), true);
            UnidbgPointer info = block.getPointer();
            UnidbgPointer sp = context.getStackPointer();
            if (log.isDebugEnabled()) {
                log.debug("dl_iterate_phdr cb={}, data={}, size={}, sp={}", cb, data, list.size(), sp);
            }

            sp = push(emulator, sp, null); // NULL-terminated
            for (LinuxModule module : list) {
                UnidbgPointer base = UnidbgPointer.pointer(emulator, module.virtualBase);
                assert base != null;
                ElfDynamicStructure dynamicStructure = module.dynamicStructure;
                boolean hasName = dynamicStructure != null && dynamicStructure.soName > 0 && dynamicStructure.dt_strtab_offset > 0;
                info.setPointer(0, base); // dlpi_addr
                info.setPointer(pointerSize, hasName ? base.share(dynamicStructure.dt_strtab_offset + dynamicStructure.soName) :
                        module.createPathMemory(emulator.getSvcMemory())); // dlpi_name
                info.setPointer(pointerSize * 2L, base.share(module.elfFile.ph_offset)); // dlpi_phdr
                info.setShort(pointerSize * 3L, module.elfFile.num_ph); // dlpi_phnum

                sp = push(emulator, sp, data);
                sp = push(emulator, sp, UnidbgPointer.pointer(emulator, size));
                sp = push(emulator, sp, info);
                sp = push(emulator, sp, cb);
                info = info.share(size, 0);
            }
            setStackPointer(emulator, sp);
            return context.getLongArg(0);
        }

        void finish() {
            if (block == null) {
                throw new IllegalStateException();
            }
            block.free();
            block = null;
        }

    }

}
