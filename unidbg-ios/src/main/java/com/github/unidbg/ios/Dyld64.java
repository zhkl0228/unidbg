package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.ios.struct.DyldUnwindSections;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.unix.struct.DlInfo64;
import com.sun.jna.Pointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Supplier;

public class Dyld64 extends Dyld {

    private static final Logger log = LoggerFactory.getLogger(Dyld64.class);

    private static final int PLATFORM_IOS = 2;

    private final MachOLoader loader;

    Dyld64(final MachOLoader loader, final SvcMemory svcMemory) {
        super(svcMemory);
        this.loader = loader;

        __dyld_register_thread_helpers = svcMemory.registerSvc(new Arm64Svc("dyld_register_thread_helpers") {
            @Override
            public long handle(Emulator<?> emulator) {
                // the table passed to dyld containing thread helpers
                Pointer helpers = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0);
                if (log.isDebugEnabled()) {
                    log.debug("registerThreadHelpers helpers={}, version={}", helpers, helpers.getLong(0));
                }
                return 0;
            }
        });
        __dyld_get_image_slide = svcMemory.registerSvc(new Arm64Svc("dyld_get_image_slide") {
            @Override
            public long handle(Emulator<?> emulator) {
                UnidbgPointer mh = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0);
                long slide = mh == null ? 0 : MachOModule.computeSlide(emulator, mh.peer);
                log.debug("__dyld_get_image_slide mh={}, slide=0x{}", mh, Long.toHexString(slide));
                return slide;
            }
        });

        /*
         * _dyld_register_func_for_remove_image registers the specified function to be
         * called when an image is removed (a bundle or a dynamic shared library) from
         * the program.
         */
        __dyld_register_func_for_remove_image = svcMemory.registerSvc(new Arm64Svc("dyld_register_func_for_remove_image") {
            @Override
            public long handle(Emulator<?> emulator) {
                Pointer callback = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_register_func_for_remove_image callback={}", callback);
                }
                return 0;
            }
        });
        __dyld_image_count = svcMemory.registerSvc(new Arm64Svc("dyld_image_count") {
            @Override
            public long handle(Emulator<?> emulator) {
                return loader.getLoadedModulesNoVirtual().size();
            }
        });
        __dyld_get_image_name = svcMemory.registerSvc(new Arm64Svc("dyld_get_image_name") {
            @Override
            public long handle(Emulator<?> emulator) {
                int image_index = emulator.getContext().getIntArg(0);
                Module[] modules = loader.getLoadedModulesNoVirtual().toArray(new Module[0]);
                if (image_index < 0 || image_index >= modules.length) {
                    return 0;
                }
                MachOModule module = (MachOModule) modules[image_index];
                return module.createPathMemory(svcMemory).peer;
            }
        });
        __dyld_get_image_header = svcMemory.registerSvc(new Arm64Svc("dyld_get_image_header") {
            @Override
            public long handle(Emulator<?> emulator) {
                int image_index = emulator.getContext().getIntArg(0);
                Module[] modules = loader.getLoadedModulesNoVirtual().toArray(new Module[0]);
                if (image_index < 0 || image_index >= modules.length) {
                    return 0;
                }
                MachOModule module = (MachOModule) modules[image_index];
                return module.machHeader;
            }
        });
        __dyld_get_image_vmaddr_slide = svcMemory.registerSvc(new Arm64Svc("dyld_get_image_vmaddr_slide") {
            @Override
            public long handle(Emulator<?> emulator) {
                int image_index = emulator.getContext().getIntArg(0);
                Module[] modules = loader.getLoadedModulesNoVirtual().toArray(new Module[0]);
                if (image_index < 0 || image_index >= modules.length) {
                    if (log.isDebugEnabled()) {
                        log.debug("__dyld_get_image_vmaddr_slide index={}", image_index);
                    }
                    return 0;
                }
                MachOModule module = (MachOModule) modules[image_index];
                long slide = module.slide;
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_get_image_vmaddr_slide index={}, slide=0x{}, module={}", image_index, Long.toHexString(slide), module.name);
                }
                return slide;
            }
        });

        /*
         * _dyld_register_func_for_add_image registers the specified function to be
         * called when a new image is added (a bundle or a dynamic shared library) to
         * the program.  When this function is first registered it is called for once
         * for each image that is currently part of the program.
         */
        __dyld_register_func_for_add_image = svcMemory.registerSvc(new Arm64Svc("dyld_register_func_for_add_image") {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                    KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                            "sub sp, sp, #0x10",
                            "stp x29, x30, [sp]",
                            "svc #0x" + Integer.toHexString(svcNumber),

                            "ldr x13, [sp]",
                            "add sp, sp, #0x8", // manipulated stack in __dyld_register_func_for_add_image
                            "cmp x13, #0",
                            "b.eq #0x38",
                            "adr lr, #-0xf", // jump to ldr x13, [sp]
                            "bic lr, lr, #0x1",

                            "ldr x0, [sp]",
                            "add sp, sp, #0x8",
                            "ldr x1, [sp]",
                            "add sp, sp, #0x8",
                            "br x13", // call (headerType *mh, unsigned long	vmaddr_slide)

                            "ldr x0, [sp]", // with return address
                            "add sp, sp, #0x8",

                            "ldp x29, x30, [sp]",
                            "add sp, sp, #0x10",
                            "ret"));
                    byte[] code = encoded.getMachineCode();
                    UnidbgPointer pointer = svcMemory.allocate(code.length, "__dyld_register_func_for_add_image");
                    pointer.write(0, code, 0, code.length);
                    return pointer;
                }
            }

            @Override
            public long handle(Emulator<?> emulator) {
                EditableArm64RegisterContext context = emulator.getContext();

                UnidbgPointer callback = context.getPointerArg(0);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_register_func_for_add_image callback={}", callback);
                }

                Pointer pointer = context.getStackPointer();
                try {
                    pointer = pointer.share(-8); // return value
                    pointer.setLong(0, 0);

                    pointer = pointer.share(-8); // NULL-terminated
                    pointer.setLong(0, 0);

                    if (callback != null && !loader.addImageCallbacks.contains(callback)) {
                        loader.addImageCallbacks.add(callback);

                        List<Module> modules = loader.getLoadedModulesNoVirtual();
                        Collections.reverse(modules);
                        for (Module md : modules) {
                            Logger log = LoggerFactory.getLogger("com.github.unidbg.ios." + md.name);
                            MachOModule mm = (MachOModule) md;
                            mm.addImageCallSet.add(callback);

                            // (headerType *mh, unsigned long	vmaddr_slide), the first one is taken from the stack first
                            pointer = pointer.share(-8);
                            pointer.setLong(0, mm.slide);
                            pointer = pointer.share(-8);
                            pointer.setLong(0, mm.machHeader);

                            String msg = "[" + md.name + "]PushAddImageFunction: 0x" + Long.toHexString(mm.machHeader);
                            if (log.isDebugEnabled()) {
                                log.debug(msg);
                            } else if (Dyld64.log.isDebugEnabled()) {
                                Dyld64.log.debug(msg);
                            }
                            pointer = pointer.share(-8); // callback
                            pointer.setPointer(0, callback);
                        }
                    }

                    return 0;
                } finally {
                    context.setStackPointer(pointer);
                }
            }
        });
        __dyld_dyld_register_image_state_change_handler = svcMemory.registerSvc(new Arm64Svc("dyld_dyld_register_image_state_change_handler") {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                    KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                            "sub sp, sp, #0x10",
                            "stp x29, x30, [sp]",
                            "svc #0x" + Integer.toHexString(svcNumber),

                            "ldr x13, [sp]",
                            "add sp, sp, #0x8", // manipulated stack in dyld_image_state_change_handler
                            "cmp x13, #0",
                            "b.eq #0x40",
                            "adr lr, #-0xf", // jump to ldr x13, [sp]
                            "bic lr, lr, #0x1",

                            "ldr x0, [sp]",
                            "add sp, sp, #0x8",
                            "ldr x1, [sp]",
                            "add sp, sp, #0x8",
                            "ldr x2, [sp]",
                            "add sp, sp, #0x8",
                            "br x13", // call (*dyld_image_state_change_handler)(enum dyld_image_states state, uint32_t infoCount, const struct dyld_image_info info[])

                            "ldr x0, [sp]", // with return address
                            "add sp, sp, #0x8",

                            "ldp x29, x30, [sp]",
                            "add sp, sp, #0x10",
                            "ret"));
                    byte[] code = encoded.getMachineCode();
                    UnidbgPointer pointer = svcMemory.allocate(code.length, "dyld_image_state_change_handler");
                    pointer.write(0, code, 0, code.length);
                    return pointer;
                }
            }
            @Override
            public long handle(Emulator<?> emulator) {
                EditableArm64RegisterContext context = emulator.getContext();
                int state = context.getIntArg(0);
                int batch = context.getIntArg(1);
                UnidbgPointer handler = context.getPointerArg(2);
                UnidbgStructure[] imageInfos;
                if (batch == 1) {
                    imageInfos = registerImageStateBatchChangeHandler(loader, state, handler, emulator);
                } else {
                    imageInfos = registerImageStateSingleChangeHandler(loader, state, handler, emulator);
                }

                Pointer pointer = context.getStackPointer();
                try {
                    pointer = pointer.share(-8); // return value
                    pointer.setLong(0, 0);

                    pointer = pointer.share(-8); // NULL-terminated
                    pointer.setLong(0, 0);

                    if (handler != null && imageInfos != null) {
                        // (*dyld_image_state_change_handler)(enum dyld_image_states state, uint32_t infoCount, const struct dyld_image_info info[])
                        pointer = pointer.share(-8);
                        pointer.setPointer(0, imageInfos.length == 0 ? null : imageInfos[0].getPointer());
                        pointer = pointer.share(-8);
                        pointer.setLong(0, imageInfos.length);
                        pointer = pointer.share(-8);
                        pointer.setLong(0, state);

                        if (log.isDebugEnabled()) {
                            log.debug("PushImageHandlerFunction: {}, imageSize={}, batch={}", handler, imageInfos.length, batch);
                        }
                        pointer = pointer.share(-8); // handler
                        pointer.setPointer(0, handler);
                    }

                    return 0;
                } finally {
                    context.setStackPointer(pointer);
                }
            }
        });
        __dyld_image_path_containing_address = svcMemory.registerSvc(new Arm64Svc("dyld_image_path_containing_address") {
            @Override
            public long handle(Emulator<?> emulator) {
                UnidbgPointer address = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0);
                MachOModule module = (MachOModule) loader.findModuleByAddress(address.peer);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_image_path_containing_address address={}, module={}", address, module);
                }
                if (module != null) {
                    return module.createPathMemory(svcMemory).peer;
                } else {
                    return 0;
                }
            }
        });
        __dyld__NSGetExecutablePath = svcMemory.registerSvc(new Arm64Svc("dyld__NSGetExecutablePath") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                Pointer buf = context.getPointerArg(0);
                Pointer bufSize = context.getPointerArg(1);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld__NSGetExecutablePath buf={}, bufSize={}", buf, bufSize);
                }
                byte[] str = emulator.getProcessName().getBytes(StandardCharsets.UTF_8);
                byte[] data = Arrays.copyOf(str, str.length + 1);
                if (bufSize.getInt(0) >= data.length) {
                    buf.write(0, data, 0, data.length);
                    return 0;
                }
                bufSize.setInt(0, data.length);
                return -1;
            }
        });
        __dyld_fast_stub_entry = svcMemory.registerSvc(new Arm64Svc("dyld_fast_stub_entry") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                UnidbgPointer imageLoaderCache = context.getPointerArg(0);
                long lazyBindingInfoOffset = context.getLongArg(1);
                MachOModule mm = (MachOModule) emulator.getMemory().findModuleByAddress(imageLoaderCache.peer);
                long result = mm.doBindFastLazySymbol(emulator, (int) lazyBindingInfoOffset);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_fast_stub_entry imageLoaderCache={}, lazyBindingInfoOffset=0x{}, result=0x{}, LR={}", imageLoaderCache, Long.toHexString(lazyBindingInfoOffset), Long.toHexString(result), context.getLRPointer());
                }
                return result;
            }
        });
        __dyld_find_unwind_sections = svcMemory.registerSvc(new Arm64Svc("dyld_find_unwind_sections") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                UnidbgPointer addr = context.getPointerArg(0);
                Pointer info = context.getPointerArg(1);
                MachOModule module = (MachOModule) emulator.getMemory().findModuleByAddress(addr.peer);
                if (module == null) {
                    log.info("__dyld_find_unwind_sections addr={}, info={}", addr, info);
                    return 0;
                } else {
                    if (log.isDebugEnabled()) {
                        log.debug("__dyld_find_unwind_sections addr={}, info={}", addr, info);
                    }
                    module.getUnwindInfo(new DyldUnwindSections(info));
                    return 1;
                }
            }
        });

        callNextInitializer = svcMemory.registerSvc(new Arm64Svc("dyld_call_next_initializer") {
            @Override
            public long handle(Emulator<?> emulator) {
                callNextInitializer(emulator);
                return 0;
            }
        });

        __dyld_dlopen = svcMemory.registerSvc(new Arm64Svc("dyld_dlopen") {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                    KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                            "sub sp, sp, #0x10",
                            "stp x29, x30, [sp]",
                            "svc #0x" + Integer.toHexString(svcNumber),

                            // the calls that dlopen left on the stack: the function and x0 to x4
                            "ldp x13, x0, [sp]",
                            "ldp x1, x2, [sp, #0x10]",
                            "ldp x3, x4, [sp, #0x20]",
                            "add sp, sp, #0x30",
                            "cbz x13, #0x28", // the last one, whose x0 is what dlopen returns
                            "blr x13",
                            "b #0xc", // the next call

                            "ldp x29, x30, [sp]",
                            "add sp, sp, #0x10",
                            "ret"));
                    byte[] code = encoded.getMachineCode();
                    UnidbgPointer pointer = svcMemory.allocate(code.length, "__dyld_dlopen");
                    pointer.write(0, code, 0, code.length);
                    return pointer;
                }
            }
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                Pointer path = context.getPointerArg(0);
                int mode = context.getIntArg(1);
                String str = path == null ? null : path.getString(0);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_dlopen path={}, mode=0x{}", str, Integer.toHexString(mode));
                }
                return dlopen(emulator, str, mode);
            }
        });

        _os_trace_redirect_func = svcMemory.registerSvc(new Arm64Svc("os_trace_redirect_func") {
            @Override
            public long handle(Emulator<?> emulator) {
                Pointer msg = emulator.getContext().getPointerArg(0);
                System.err.println("_os_trace_redirect_func msg=" + msg.getString(0));
                return 1;
            }
        }).peer;

        sandbox_check = svcMemory.registerSvc(new Arm64Svc("sandbox_check") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext ctx = emulator.getContext();
                int pid = ctx.getIntArg(0);
                Pointer operation = ctx.getPointerArg(1);
                int type = ctx.getIntArg(2);
                if (log.isDebugEnabled()) {
                    log.debug("sandbox_check pid={}, operation={}, type={}", pid, operation == null ? null : operation.getString(0), type);
                }
                return ((DarwinSyscallHandler) emulator.getSyscallHandler()).isSandboxed() ? 1 : 0;
            }
        }).peer;

        __availability_version_check = svcMemory.registerSvc(new Arm64Svc("availability_version_check") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext ctx = emulator.getContext();
                int count = ctx.getIntArg(0);
                Pointer versions = ctx.getPointerArg(1); // struct dyld_build_version_t { platform, version }
                for (int i = 0; i < count; i++) {
                    if (versions.getInt(i * 8L) == PLATFORM_IOS) { // the first one decides
                        SystemVersion systemVersion = new SystemVersion(loader.getSystemVersion());
                        int version = versions.getInt(i * 8L + 4);
                        log.debug("_availability_version_check version=0x{}, systemVersion={}", Integer.toHexString(version), systemVersion);
                        return systemVersion.packed() >= version ? 1 : 0;
                    }
                }
                return 1;
            }
        }).peer;

        __dyld_dlsym = svcMemory.registerSvc(new Arm64Svc("dyld_dlsym") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                long handle = context.getLongArg(0);
                Pointer symbol = context.getPointerArg(1);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_dlsym handle=0x{}, symbol={}", Long.toHexString(handle), symbol.getString(0));
                }

                String symbolName = symbol.getString(0);
                if ((int) handle == Dyld.RTLD_MAIN_ONLY && "_os_trace_redirect_func".equals(symbolName)) {
                    return _os_trace_redirect_func;
                }
                if ("sandbox_check".equals(symbolName)) {
                    return sandbox_check;
                }
                if ("_availability_version_check".equals(symbolName)) {
                    return __availability_version_check;
                }
                if ("objc_addLoadImageFunc".equals(symbolName)) {
                    return __dyld_register_func_for_add_image.peer;
                }

                return dlsym(emulator, handle, "_" + symbolName);
            }
        });
        __dyld_dladdr = svcMemory.registerSvc(new Arm64Svc("dyld_dladdr") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                long addr = context.getLongArg(0);
                Pointer info = context.getPointerArg(1);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_dladdr addr=0x{}, info={}", Long.toHexString(addr), info);
                }
                MachOModule module = (MachOModule) loader.findModuleByAddress(addr);
                if (module == null) {
                    return 0;
                }

                Symbol symbol = module.findClosestSymbolByAddress(addr, true);

                DlInfo64 dlInfo = new DlInfo64(info);
                dlInfo.dli_fname = UnidbgPointer.nativeValue(module.createPathMemory(svcMemory));
                dlInfo.dli_fbase = module.machHeader;
                if (symbol != null) {
                    dlInfo.dli_sname = UnidbgPointer.nativeValue(symbol.createNameMemory(svcMemory));
                    dlInfo.dli_saddr = symbol.getAddress();
                }
                dlInfo.pack();
                return 1;
            }
        });
        __dyld_dlclose = svcMemory.registerSvc(new Arm64Svc("dyld_dlclose") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                long handler = context.getLongArg(0);
                if (log.isDebugEnabled()) {
                    log.debug("__dyld_dlclose handler=0x{}", Long.toHexString(handler));
                }
                return 0;
            }
        });
        __dyld_dlerror = svcMemory.registerSvc(new Arm64Svc("dyld_dlerror") {
            @Override
            public long handle(Emulator<?> emulator) {
                return takeError();
            }
        });
        __dyld_dlopen_preflight = svcMemory.registerSvc(new Arm64Svc("dyld_dlopen_preflight") {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                Pointer path = context.getPointerArg(0);
                String pathname = path.getString(0);
                MachOLoader loader = (MachOLoader) emulator.getMemory();
                boolean canLoad = loader.dlopen_preflight(pathname);
                if (log.isDebugEnabled()) {
                    log.debug("dlopen_preflight path={}, canLoad={}", pathname, canLoad);
                }
                return canLoad ? 1 : 0;
            }
        });
        __dyld_fork_child = svcMemory.registerSvc(new Arm64Svc("dyld_fork_child") {
            @Override
            public long handle(Emulator<?> emulator) {
                if (log.isDebugEnabled()) {
                    log.debug("_dyld_fork_child");
                }
                return 0;
            }
        });
        __dyld_shared_cache_some_image_overridden = svcMemory.registerSvc(new Arm64Svc("dyld_shared_cache_some_image_overridden") {
            @Override
            public long handle(Emulator<?> emulator) {
                return 0;
            }
        });
    }

    private final Pointer __dyld_image_count;
    private final Pointer __dyld_get_image_name;
    private final Pointer __dyld_get_image_header;
    private final Pointer __dyld_get_image_vmaddr_slide;
    private final Pointer __dyld_get_image_slide;
    private final UnidbgPointer __dyld_register_func_for_add_image;
    private final Pointer __dyld_register_func_for_remove_image;
    private final Pointer __dyld_register_thread_helpers;
    private final Pointer __dyld_dyld_register_image_state_change_handler;
    private final Pointer __dyld_image_path_containing_address;
    private final Pointer __dyld__NSGetExecutablePath;
    private final Pointer __dyld_fast_stub_entry;
    private final Pointer __dyld_find_unwind_sections;
    private final Pointer __dyld_fork_child;

    @Override
    final int _stub_binding_helper() {
        log.info("dyldLazyBinder");
        return 0;
    }

    private final Pointer __dyld_dlopen;
    private final Pointer __dyld_dlsym;
    private final Pointer __dyld_dladdr;
    private final Pointer __dyld_dlclose;
    private final Pointer __dyld_dlerror;
    private final Pointer __dyld_dlopen_preflight;
    private final Pointer __dyld_shared_cache_some_image_overridden;
    private final long _os_trace_redirect_func;
    private final long sandbox_check;
    private final long __availability_version_check;

    @Override
    final int _dyld_func_lookup(Emulator<?> emulator, String name, Pointer address) {
        log.debug("_dyld_func_lookup name={}", name);
        switch (name) {
            case "__dyld_fast_stub_entry": // fastBindLazySymbol
                address.setPointer(0, __dyld_fast_stub_entry);
                return 1;
            case "__dyld__NSGetExecutablePath":
                address.setPointer(0, __dyld__NSGetExecutablePath);
                return 1;
            case "__dyld_get_image_name":
                address.setPointer(0, __dyld_get_image_name);
                return 1;
            case "__dyld_get_image_header":
                address.setPointer(0, __dyld_get_image_header);
                return 1;
            case "__dyld_get_image_slide":
                address.setPointer(0, __dyld_get_image_slide);
                return 1;
            case "__dyld_get_image_vmaddr_slide":
                address.setPointer(0, __dyld_get_image_vmaddr_slide);
                return 1;
            case "__dyld_image_count":
                address.setPointer(0, __dyld_image_count);
                return 1;
            case "__dyld_dlopen_preflight":
                address.setPointer(0, __dyld_dlopen_preflight);
                return 1;
            case "__dyld_dlopen":
                address.setPointer(0, __dyld_dlopen);
                return 1;
            case "__dyld_dladdr":
                address.setPointer(0, __dyld_dladdr);
                return 1;
            case "__dyld_dlclose":
                address.setPointer(0, __dyld_dlclose);
                return 1;
            case "__dyld_dlerror":
                address.setPointer(0, __dyld_dlerror);
                return 1;
            case "__dyld_dlsym":
                address.setPointer(0, __dyld_dlsym);
                return 1;
            case "__dyld_register_thread_helpers":
                address.setPointer(0, __dyld_register_thread_helpers);
                return 1;
            case "__dyld_image_path_containing_address":
                address.setPointer(0, __dyld_image_path_containing_address);
                return 1;
            case "__dyld_register_func_for_remove_image":
                address.setPointer(0, __dyld_register_func_for_remove_image);
                return 1;
            case "__dyld_find_unwind_sections":
                address.setPointer(0, __dyld_find_unwind_sections);
                return 1;
            case "__dyld_register_func_for_add_image":
                address.setPointer(0, __dyld_register_func_for_add_image);
                return 1;
            case "__dyld_dyld_register_image_state_change_handler":
                address.setPointer(0, __dyld_dyld_register_image_state_change_handler);
                return 1;
            case "__dyld_fork_child":
                address.setPointer(0, __dyld_fork_child);
                return 1;
            case "__dyld_shared_cache_some_image_overridden":
                address.setPointer(0, __dyld_shared_cache_some_image_overridden);
                return 1;
            default:
                log.info("_dyld_func_lookup name={}, address={}", name, address);
                break;
        }
        address.setPointer(0, null);
        return 0;
    }

    private long dlopen(Emulator<?> emulator, String path, int mode) {
        Memory memory = emulator.getMemory();
        Collection<Module> loaded = memory.getLoadedModules();
        Module module = path == null ? null : memory.dlopen(path, false);
        List<long[]> calls;
        long ret;
        if (module != null) {
            List<MachOModule> added = new ArrayList<>();
            for (Module m : memory.getLoadedModules()) {
                if (!loaded.contains(m)) {
                    added.add((MachOModule) m);
                }
            }
            if (log.isDebugEnabled()) {
                log.debug("dlopen path={}, added={}", path, added);
            }
            calls = getCallsForAdded(emulator, added);
            ((MachOModule) module).checkInitialized();
            ret = ((MachOModule) module).machHeader;
        } else {
            calls = Collections.emptyList();
            if (path == null) {
                ret = (mode & RTLD_FIRST) != 0 ? RTLD_MAIN_ONLY : RTLD_DEFAULT;
            } else {
                ret = 0;
                dlopenFailed(emulator, path);
            }
        }

        EditableArm64RegisterContext context = emulator.getContext();
        Pointer pointer = pushCall(context.getStackPointer(), 0, ret);
        for (int i = calls.size() - 1; i >= 0; i--) {
            pointer = pushCall(pointer, calls.get(i));
        }
        context.setStackPointer(pointer);
        return 0;
    }

    private void dlopenFailed(Emulator<?> emulator, String path) {
        setError("Resolve library " + path + " failed");
        if ("/usr/sbin/aslmanager".equals(path) ||
                "/System/Library/PrivateFrameworks/Librarian.framework/Librarian".equals(path) ||
                "/System/Library/PrivateFrameworks/CloudDocs.framework/CloudDocs".equals(path) ||
                "/System/Library/PrivateFrameworks/Symptoms.framework/Frameworks/SymptomReporter.framework/SymptomReporter".equals(path)) {
            return;
        }
        log.info("dlopen failed: {}", path);
        if (log.isDebugEnabled()) {
            emulator.attach().debug("dlopen failed: " + path);
        }
    }

    /**
     * What has to be called for modules that dlopen added, in the order of a device: who asked for new images is told, then the
     * Objective-C runtime, and then each module is initialized, its +load methods first.
     *
     * @param added a module comes after those it needs
     */
    private List<long[]> getCallsForAdded(Emulator<?> emulator, List<MachOModule> added) {
        List<long[]> calls = new ArrayList<>();
        for (int i = added.size() - 1; i >= 0; i--) {
            MachOModule mm = added.get(i);
            for (UnidbgPointer callback : loader.addImageCallbacks) {
                if (mm.addImageCallSet.add(callback)) {
                    calls.add(new long[]{callback.peer, mm.machHeader, mm.slide});
                }
            }
        }
        if (loader._objcNotifyMapped != null && !added.isEmpty()) {
            calls.add(mapForObjc(emulator.getSvcMemory(), added));
        }
        for (MachOModule mm : added) {
            if (mm.symbolNotBound.isEmpty()) {
                mm.initialize(module -> {
                    addLoadCall(emulator, module, calls);
                    calls.add(createNextCall(module.takeInitCalls(emulator)));
                });
            }
            addLoadCall(emulator, mm, calls);
        }
        return calls;
    }

    private final Map<Integer, Supplier<long[]>> initCalls = new HashMap<>();
    private int lastInitCalls;
    private final UnidbgPointer callNextInitializer;

    /**
     * @param initializers gives the initializers of a module one after the other
     * @return the call of a function that has the next one of them called right after it, and then this again
     */
    private long[] createNextCall(Supplier<long[]> initializers) {
        initCalls.put(++lastInitCalls, initializers);
        return new long[]{callNextInitializer.peer, lastInitCalls};
    }

    private void callNextInitializer(Emulator<?> emulator) {
        EditableArm64RegisterContext context = emulator.getContext();
        int id = context.getIntArg(0);
        long[] call = initCalls.get(id).get();
        if (call == null) {
            initCalls.remove(id);
        } else {
            Pointer pointer = pushCall(context.getStackPointer(), callNextInitializer.peer, id);
            context.setStackPointer(pushCall(pointer, call));
        }
    }

    private void addLoadCall(Emulator<?> emulator, MachOModule module, List<long[]> calls) {
        if (loader._objcNotifyInit != null && !module.objcNotifyInit) {
            calls.add(new long[]{loader._objcNotifyInit.peer, UnidbgPointer.nativeValue(module.createPathMemory(emulator.getSvcMemory())), module.machHeader});
            module.objcNotifyInit = true;
        }
    }

    // void (*_dyld_objc_notify_mapped)(unsigned count, const char* const paths[], const struct mach_header* const mh[])
    private long[] mapForObjc(SvcMemory svcMemory, List<MachOModule> added) {
        int count = added.size();
        UnidbgPointer paths = svcMemory.allocate(16 * count, "dyld_objc_notify_mapped");
        UnidbgPointer headers = paths.share(8L * count, 0);
        for (int i = 0; i < count; i++) {
            MachOModule mm = added.get(count - 1 - i);
            paths.setPointer(i * 8L, mm.createPathMemory(svcMemory));
            headers.setLong(i * 8L, mm.machHeader);
            mm.objcNotifyMapped = true;
        }
        return new long[]{loader._objcNotifyMapped.peer, count, paths.peer, headers.peer};
    }

    /**
     * @param call the function and up to five arguments
     */
    private static Pointer pushCall(Pointer stack, long... call) {
        Pointer pointer = stack.share(-0x30);
        for (int i = 0; i < 6; i++) {
            pointer.setLong(i * 8L, i < call.length ? call[i] : 0);
        }
        return pointer;
    }

    private long _abort;
    private long _asl_open;

    private long __dyld_objc_notify_register;
    private long __dyld_get_prog_image_header;
    private long _dyld_image_header_containing_address;

    @Override
    public long hook(final SvcMemory svcMemory, String libraryName, String symbolName, final long old) {
        if ("_dyld_image_header_containing_address".equals(symbolName)) {
            if (_dyld_image_header_containing_address == 0) {
                _dyld_image_header_containing_address = svcMemory.registerSvc(new Arm64Svc("dyld_image_header_containing_address") {
                    @Override
                    public long handle(Emulator<?> emulator) {
                        RegisterContext context = emulator.getContext();
                        long address = context.getLongArg(0);
                        MachOModule mm = (MachOModule) emulator.getMemory().findModuleByAddress(address);
                        return mm == null ? 0L : mm.machHeader;
                    }
                }).peer;
            }
            return _dyld_image_header_containing_address;
        }
        if ("libobjc.A.dylib".equals(libraryName)) {
            if ("__dyld_get_prog_image_header".equals(symbolName)) {
                if (__dyld_get_prog_image_header == 0) {
                    __dyld_get_prog_image_header = svcMemory.registerSvc(new Arm64Svc("dyld_get_prog_image_header") {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            MachOLoader loader = (MachOLoader) emulator.getMemory();
                            MachOModule mm = (MachOModule) loader.getExecutableModule();
                            if (mm == null) {
                                throw new IllegalStateException();
                            }
                            return mm.machHeader;
                        }
                    }).peer;
                }
                return __dyld_get_prog_image_header;
            }
            /*
             * Note: only for use by objc runtime
             * Register handlers to be called when objc images are mapped, unmapped, and initialized.
             * Dyld will call back the "mapped" function with an array of images that contain an objc-image-info section.
             * Those images that are dylibs will have the ref-counts automatically bumped, so objc will no longer need to
             * call dlopen() on them to keep them from being unloaded.  During the call to _dyld_objc_notify_register(),
             * dyld will call the "mapped" function with already loaded objc images.  During any later dlopen() call,
             * dyld will also call the "mapped" function.  Dyld will call the "init" function when dyld would be called
             * initializers in that image.  This is when objc calls any +load methods in that image.
             */
            if ("__dyld_objc_notify_register".equals(symbolName)) {
                if (__dyld_objc_notify_register == 0) {
                    __dyld_objc_notify_register = svcMemory.registerSvc(new Arm64Svc("dyld_objc_notify_register") {
                        private MemoryBlock block;
                        private final List<MachOModule> list = new ArrayList<>(10);
                        private final boolean objcNotifyInit = false;
                        @Override
                        public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                            try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                                KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                                        "sub sp, sp, #0x10",
                                        "stp x29, x30, [sp]",
                                        "svc #0x" + Integer.toHexString(svcNumber),

                                        "blr x13", // call (*_dyld_objc_notify_mapped)(unsigned count, const char* const paths[], const struct mach_header* const mh[]);

                                        "ldr x13, [sp]",
                                        "add sp, sp, #0x8", // manipulated stack in dyld_objc_notify_register
                                        "cmp x13, #0",
                                        "b.eq #0x30",
                                        "adr lr, #-0x10", // jump to ldr x13, [sp]
                                        "ldp x0, x1, [sp]",
                                        "add sp, sp, #0x10",
                                        "br x13", // call _dyld_objc_notify_init

                                        "mov x8, #0",
                                        "mov x12, #0x" + Integer.toHexString(svcNumber),
                                        "mov x16, #0x" + Integer.toHexString(Svc.POST_CALLBACK_SYSCALL_NUMBER),
                                        "svc #0",

                                        "ldp x29, x30, [sp]",
                                        "add sp, sp, #0x10",
                                        "ret"));
                                byte[] code = encoded.getMachineCode();
                                UnidbgPointer pointer = svcMemory.allocate(code.length, "dyld_objc_notify_register");
                                pointer.write(0, code, 0, code.length);
                                if (log.isDebugEnabled()) {
                                    log.debug("_dyld_objc_notify_register pointer={}", pointer);
                                }
                                return pointer;
                            }
                        }
                        @Override
                        public long handle(Emulator<?> emulator) {
                            if (block != null) {
                                throw new IllegalStateException();
                            }

                            EditableArm64RegisterContext context = emulator.getContext();
                            UnidbgPointer mapped = context.getPointerArg(0);
                            UnidbgPointer init = context.getPointerArg(1);
                            UnidbgPointer unmapped = context.getPointerArg(2);
                            if (mapped == null || init == null) {
                                throw new IllegalStateException();
                            }

                            if (log.isDebugEnabled()) {
                                log.debug("__dyld_objc_notify_register mapped={}, init={}, unmapped={}", mapped, init, unmapped);
                            }
                            MachOLoader loader = (MachOLoader) emulator.getMemory();
                            loader._objcNotifyMapped = mapped;
                            loader._objcNotifyInit = init;
                            for (MachOModule mm : loader.modules.values()) {
                                if (!mm.isVirtual()) {
                                    list.add(mm);
                                }
                            }
                            Collections.reverse(list);

                            Pointer pointer = context.getStackPointer();
                            try {
                                pointer = pointer.share(-8); // NULL-terminated
                                pointer.setLong(0, 0);

                                if (objcNotifyInit) {
                                    for (MachOModule mm : list) {
                                        // typedef void (*_dyld_objc_notify_init)(const char* path, const struct mach_header* mh);
                                        pointer = pointer.share(-8);
                                        pointer.setLong(0, mm.machHeader);
                                        pointer = pointer.share(-8);
                                        pointer.setPointer(0, mm.createPathMemory(svcMemory));
                                        pointer = pointer.share(-8); // _dyld_objc_notify_init
                                        pointer.setPointer(0, init);
                                    }
                                }
                            } finally {
                                context.setStackPointer(pointer);
                            }

                            block = emulator.getMemory().malloc(16 * list.size(), true);
                            UnidbgPointer paths = block.getPointer();
                            UnidbgPointer mh = paths.share(8L * list.size(), 8L * list.size());
                            for (int i = 0; i < list.size(); i++) {
                                MachOModule mm = list.get(i);
                                paths.setPointer(i * 8L, mm.createPathMemory(svcMemory));
                                mh.setLong(i * 8L, mm.machHeader);
                            }

                            context.setXLong(1, UnidbgPointer.nativeValue(paths));
                            context.setXLong(2, UnidbgPointer.nativeValue(mh));
                            context.setXLong(13, UnidbgPointer.nativeValue(mapped));
                            return list.size();
                        }
                        @Override
                        public void handlePostCallback(Emulator<?> emulator) {
                            super.handlePostCallback(emulator);

                            if (block == null) {
                                throw new IllegalStateException();
                            }
                            for (MachOModule mm : list) {
                                mm.objcNotifyMapped = true;
                                mm.objcNotifyInit = objcNotifyInit;
                            }
                            list.clear();
                            block.free();
                            block = null;
                        }
                    }).peer;
                }
                return __dyld_objc_notify_register;
            }
        }
        if ("libsystem_c.dylib".equals(libraryName)) {
            if ("_abort".equals(symbolName)) {
                if (_abort == 0) {
                    _abort = svcMemory.registerSvc(new Arm64Svc("abort") {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            if (((DarwinSyscallHandler) emulator.getSyscallHandler()).isExitEndsCall()) {
                                throw new IllegalStateException("The guest called abort(), and may have written the reason to its standard error or its log");
                            }
                            System.err.println("abort");
                            emulator.attach().debug("abort() called");
                            // ends the call, with what one gives that ended with an invalid memory access
                            emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_LR, emulator.getReturnAddress());
                            return -1;
                        }
                    }).peer;
                }
                return _abort;
            }
        } else if ("libsystem_asl.dylib".equals(libraryName)) {
            if ("_asl_open".equals(symbolName)) {
                if (_asl_open == 0) {
                    _asl_open = svcMemory.registerSvc(new Arm64Hook() {
                        @Override
                        protected HookStatus hook(Emulator<?> emulator) {
                            EditableArm64RegisterContext context = emulator.getContext();
                            Pointer ident = context.getPointerArg(0);
                            Pointer facility = context.getPointerArg(1);
                            int opts = context.getIntArg(2);
                            if (log.isDebugEnabled()) {
                                log.debug("_asl_open ident={}, facility={}, opts=0x{}", ident == null ? null : ident.getString(0), facility == null ? null : facility.getString(0), Integer.toHexString(opts));
                            }
                            context.setXLong(2, opts | ASL_OPT_STDERR);
                            return HookStatus.RET(emulator, old);
                        }
                    }).peer;
                }
                return _asl_open;
            }
        }
        return 0;
    }

}
