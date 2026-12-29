package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.ios.objc.Constants;
import com.github.unidbg.ios.struct.sysctl.DyldAllImageInfos32;
import com.github.unidbg.ios.struct.sysctl.DyldAllImageInfos64;
import com.github.unidbg.ios.struct.sysctl.DyldImageInfo32;
import com.github.unidbg.ios.struct.sysctl.DyldImageInfo64;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.List;

/**
 * The struct dyld_all_image_infos of a process, with which dyld tells debuggers and crash reporters of the loaded images. dyld
 * changes it with each image, this one when somebody asks for it.
 */
final class AllImageInfos {

    private static final String DYLD_VERSION = "324.1";

    private final MachOLoader loader;
    private Pointer dyldVersion;
    private MemoryBlock infos;
    private MemoryBlock images;
    private int capacity; // of the images

    AllImageInfos(MachOLoader loader) {
        this.loader = loader;
    }

    /**
     * @return gives this back what it knows of the memory of the current process
     */
    Runnable save() {
        MemoryBlock infos = this.infos, images = this.images;
        int capacity = this.capacity;
        return () -> {
            this.infos = infos;
            this.images = images;
            this.capacity = capacity;
        };
    }

    UnidbgPointer update(Emulator<?> emulator) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        List<Module> modules = loader.getLoadedModulesNoVirtual();
        int imageSize = UnidbgStructure.calculateSize(emulator.is64Bit() ? DyldImageInfo64.class : DyldImageInfo32.class);
        if (infos == null) {
            dyldVersion = svcMemory.writeStackString(DYLD_VERSION);
            infos = loader.malloc(emulator.getPageSize(), true);
        }
        if (modules.size() > capacity) {
            if (images != null) {
                images.free();
            }
            capacity = modules.size() * 2;
            images = loader.malloc(capacity * imageSize, true);
        }

        UnidbgPointer pointer = infos.getPointer();
        if (emulator.is64Bit()) {
            write64(svcMemory, modules, imageSize, pointer);
        } else {
            write32(svcMemory, modules, imageSize, pointer);
        }
        return pointer;
    }

    private void write64(SvcMemory svcMemory, List<Module> modules, int imageSize, UnidbgPointer pointer) {
        Pointer image = images.getPointer();
        for (Module module : modules) {
            MachOModule mm = (MachOModule) module;
            DyldImageInfo64 info = new DyldImageInfo64(image);
            info.imageLoadAddress = mm.machHeader;
            info.imageFilePath = UnidbgPointer.nativeValue(mm.createPathMemory(svcMemory));
            info.pack();
            image = image.share(imageSize);
        }

        Module libdyld = loader.findModule("libdyld.dylib");
        DyldAllImageInfos64 all = new DyldAllImageInfos64(pointer);
        all.version = 14;
        all.infoArrayCount = modules.size();
        all.infoArray = UnidbgPointer.nativeValue(images.getPointer());
        all.libSystemInitialized = Constants.YES;
        all.dyldImageLoadAddress = libdyld == null ? 0 : ((MachOModule) libdyld).machHeader;
        all.dyldVersion = UnidbgPointer.nativeValue(dyldVersion);
        all.dyldAllImageInfosAddress = pointer.peer;
        all.initialImageCount = modules.size();
        loader.describeSharedCache(all);
        all.pack();
    }

    private void write32(SvcMemory svcMemory, List<Module> modules, int imageSize, UnidbgPointer pointer) {
        Pointer image = images.getPointer();
        for (Module module : modules) {
            MachOModule mm = (MachOModule) module;
            DyldImageInfo32 info = new DyldImageInfo32(image);
            info.imageLoadAddress = (int) mm.machHeader;
            info.imageFilePath = (int) UnidbgPointer.nativeValue(mm.createPathMemory(svcMemory));
            info.pack();
            image = image.share(imageSize);
        }

        Module libdyld = loader.findModule("libdyld.dylib");
        DyldAllImageInfos32 all = new DyldAllImageInfos32(pointer);
        all.version = 14;
        all.infoArrayCount = modules.size();
        all.infoArray = (int) UnidbgPointer.nativeValue(images.getPointer());
        all.libSystemInitialized = Constants.YES;
        all.dyldImageLoadAddress = libdyld == null ? 0 : (int) ((MachOModule) libdyld).machHeader;
        all.dyldVersion = (int) UnidbgPointer.nativeValue(dyldVersion);
        all.dyldAllImageInfosAddress = (int) pointer.peer;
        all.initialImageCount = modules.size();
        all.pack();
    }

}
