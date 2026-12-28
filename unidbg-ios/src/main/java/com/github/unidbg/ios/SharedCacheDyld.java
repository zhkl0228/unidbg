package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.ToLongFunction;

/**
 * What libdyld of a dyld shared cache asks dyld for: more than that of iOS 7.1, and everything with _dyld_func_lookup, as the
 * cache is bound to the functions of libdyld already.
 */
class SharedCacheDyld extends Dyld64 {

    final SvcMemory svcMemory;
    private final Map<String, Pointer> functions = new HashMap<>();

    SharedCacheDyld(SharedCacheLoader loader, SvcMemory svcMemory) {
        super(loader, svcMemory);
        this.svcMemory = svcMemory;

        add("__dyld_get_shared_cache_range", context -> { // const void* (size_t* length)
            context.getPointerArg(0).setLong(0, loader.getCacheSize());
            return loader.getCacheAddress();
        });
        add("__dyld_get_shared_cache_uuid", context -> { // bool (uuid_t)
            context.getPointerArg(0).write(0, loader.getCacheUUID(), 0, 16);
            return 1;
        });
        Pointer path = svcMemory.writeStackString(loader.getCachePath());
        add("__dyld_shared_cache_file_path", context -> UnidbgPointer.nativeValue(path));
        add("__dyld_images_for_addresses", context -> findImages(loader, context));
        add("__dyld_get_all_image_infos", context -> loader.updateAllImageInfos().peer);
        add("__dyld_process_is_restricted", context -> 0);
        add("__dyld_has_inserted_or_interposing_libraries", context -> 0);
        add("__dyld_is_memory_immutable", context -> { // bool (const void* addr, size_t length)
            long address = context.getLongArg(0);
            return isImmutable(loader, address, address + context.getLongArg(1)) ? 1 : 0;
        });
        functions.put("__dyld_register_for_image_loads", svcMemory.registerSvc(new CallingSvc("dyld_register_for_image_loads") {
            @Override
            public long handle(Emulator<?> emulator) {
                UnidbgPointer callback = emulator.getContext().getPointerArg(0);
                loader.loadImageCallbacks.add(callback);
                List<long[]> calls = new ArrayList<>();
                for (Module module : loader.getLoadedModulesNoVirtual()) {
                    MachOModule mm = (MachOModule) module;
                    mm.addImageCallSet.add(callback);
                    calls.add(mm.createLoadCall(callback));
                }
                pushCalls(emulator, calls, 0);
                return 0;
            }
        }));
        functions.put("__dyld_register_for_bulk_image_loads", svcMemory.registerSvc(new CallingSvc("dyld_register_for_bulk_image_loads") {
            @Override
            public long handle(Emulator<?> emulator) {
                UnidbgPointer callback = emulator.getContext().getPointerArg(0);
                loader.bulkImageCallbacks.add(callback);
                List<MachOModule> modules = new ArrayList<>();
                loader.getLoadedModulesNoVirtual().forEach(module -> modules.add((MachOModule) module));
                pushCalls(emulator, loader.getBulkCalls(modules), 0);
                return 0;
            }
        }));
        for (String name : new String[]{"__dyld_objc_notify_register", "__dyld_get_prog_image_header"}) {
            functions.put(name, UnidbgPointer.pointer(loader.getEmulator(), hook(svcMemory, "libobjc.A.dylib", name, 0)));
        }
        functions.put("__dyld_get_image_header_containing_address", UnidbgPointer.pointer(loader.getEmulator(), hook(svcMemory, "libdyld.dylib", "_dyld_image_header_containing_address", 0)));
    }

    /**
     * Whether it is in a part of the cache or of a loaded image that nobody writes to.
     */
    private static boolean isImmutable(SharedCacheLoader loader, long begin, long end) {
        if (loader.isImmutable(begin, end)) {
            return true;
        }
        Module module = loader.findModuleByAddress(begin);
        return module != null && module.getRegions().stream().anyMatch(region ->
                region.begin <= begin && end <= region.end && (region.perms & UnicornConst.UC_PROT_WRITE) == 0);
    }

    final void add(String name, Pointer function) {
        functions.put(name, function);
    }

    final void add(String name, ToLongFunction<RegisterContext> function) {
        add(name, svcMemory.registerSvc(new Arm64Svc(name) {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.applyAsLong(emulator.getContext());
            }
        }));
    }

    /**
     * What the libraries of the bundled system do not have is not there with those of the cache, or they have it.
     */
    @Override
    long findOwnFunction(long handle, String symbolName) {
        return "_os_trace_redirect_func".equals(symbolName) ? super.findOwnFunction(handle, symbolName) : 0;
    }

    /**
     * void _dyld_images_for_addresses(unsigned count, const void* addresses[], struct dyld_image_uuid_offset infos[])
     */
    private static long findImages(SharedCacheLoader loader, RegisterContext context) {
        Pointer addresses = context.getPointerArg(1);
        Pointer infos = context.getPointerArg(2);
        for (int i = 0; i < context.getIntArg(0); i++) {
            long address = addresses.getLong(i * 8L);
            MachOModule module = (MachOModule) loader.findModuleByAddress(address);
            Pointer info = infos.share(i * IMAGE_OFFSET_SIZE); // uuid_t uuid, uint64_t offsetInImage, const mach_header* image
            info.clear(IMAGE_OFFSET_SIZE);
            if (module != null) {
                info.write(0, module.getUUID(), 0, 16);
                info.setLong(16, address - module.machHeader);
                info.setLong(24, module.machHeader);
            }
        }
        return 0;
    }

    private static final long IMAGE_OFFSET_SIZE = 32;

    /** Those that have got another name, some with who has called libdyld as another argument, by the names that they had before. */
    private static final Map<String, String> RENAMED = new HashMap<>();
    static {
        RENAMED.put("__dyld_dlopen_internal", "__dyld_dlopen");
        RENAMED.put("__dyld_dlopen_preflight_internal", "__dyld_dlopen_preflight");
        RENAMED.put("__dyld_dlsym_internal", "__dyld_dlsym");
        RENAMED.put("__dyld_dlopen_from", "__dyld_dlopen");
        RENAMED.put("__dyld_dlopen_audited", "__dyld_dlopen");
        RENAMED.put("__dyld_image_header_containing_address", "__dyld_get_image_header_containing_address");
    }

    @Override
    Pointer findFunction(String name) {
        String renamed = RENAMED.getOrDefault(name, name);
        Pointer function = functions.get(renamed);
        return function == null ? super.findFunction(renamed) : function;
    }

}
