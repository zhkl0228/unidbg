package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Since iOS 17 the functions get structs of the type _dyld_objc_notify_mapped_info.
 */
final class ImageInfoCallbacks extends ObjcCallbacks {

    private static final int INFO_SIZE = 32;
    private static final int REFERENCES_OPTIMIZED = 1;
    private static final int BLOCK_IS_GLOBAL = 1 << 28;

    private final UnidbgPointer makeImageMutable;
    private final Map<MachOModule, Long> infos = new HashMap<>(); // of the images that it was told of

    ImageInfoCallbacks(long mapped, long init, SvcMemory svcMemory) {
        super(mapped, init);
        this.makeImageMutable = svcMemory.allocate(32, "make image mutable"); // struct Block_layout, which nobody copies
        makeImageMutable.setInt(8, BLOCK_IS_GLOBAL);
        makeImageMutable.setPointer(16, svcMemory.registerSvc(new Arm64Svc("make_image_mutable") {
            @Override
            public long handle(Emulator<?> emulator) {
                return 0; // the data of the cache can be written to at any time
            }
        }));
    }

    private long createInfos(SvcMemory svcMemory, List<MachOModule> modules) {
        UnidbgPointer infos = svcMemory.allocate(INFO_SIZE * modules.size(), "dyld images");
        for (int i = 0; i < modules.size(); i++) {
            MachOModule module = modules.get(i);
            Pointer info = infos.share((long) i * INFO_SIZE);
            info.setLong(0, module.machHeader);
            info.setPointer(8, module.createPathMemory(svcMemory));
            info.setLong(16, 0); // what dyld knows of its sections, for _dyld_lookup_section_info
            info.setInt(24, module.getLibraryFile() instanceof SharedCacheImage ? REFERENCES_OPTIMIZED : 0);
            this.infos.put(module, infos.peer + (long) i * INFO_SIZE);
        }
        return infos.peer;
    }

    /**
     * @return void (*mapped)(unsigned count, const struct _dyld_objc_notify_mapped_info infos[], void (^makeImageMutable)(uint32_t index)) and what it gets
     */
    @Override
    long[] createMappedCall(SvcMemory svcMemory, List<MachOModule> modules) {
        return new long[]{mapped, modules.size(), createInfos(svcMemory, modules), makeImageMutable.peer};
    }

    /**
     * @return void (*init)(const struct _dyld_objc_notify_mapped_info* info) and what it gets
     */
    @Override
    long[] createInitCall(SvcMemory svcMemory, MachOModule module) {
        return new long[]{init, infos.get(module)};
    }

}
