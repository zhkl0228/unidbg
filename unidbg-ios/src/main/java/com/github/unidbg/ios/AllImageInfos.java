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
import unicorn.UnicornConst;

import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The struct dyld_all_image_infos of a process, with which dyld tells debuggers and crash reporters of the loaded images. dyld
 * changes it with each image, this one when somebody asks for it.
 */
final class AllImageInfos {

    private static final String DYLD_VERSION = "324.1";

    private static final int NOTIFICATION = 16; // the offset of the member in struct dyld_all_image_infos

    private static final int NOP = 0xd503201f, RET = 0xd65f03c0;

    private final MachOLoader loader;
    private Pointer dyldVersion;
    private MemoryBlock infos;
    private MemoryBlock images;
    private int capacity; // of the images
    private final Set<MachOModule> notified = new HashSet<>();

    AllImageInfos(MachOLoader loader) {
        this.loader = loader;
    }

    /**
     * @return gives this back what it knows of the memory of the current process
     */
    Runnable save() {
        MemoryBlock infos = this.infos, images = this.images;
        int capacity = this.capacity;
        Set<MachOModule> notified = new HashSet<>(this.notified);
        return () -> {
            this.infos = infos;
            this.images = images;
            this.capacity = capacity;
            this.notified.clear();
            this.notified.addAll(notified);
        };
    }

    UnidbgPointer update(Emulator<?> emulator) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        List<Module> modules = loader.getLoadedModulesNoVirtual();
        int imageSize = UnidbgStructure.calculateSize(emulator.is64Bit() ? DyldImageInfo64.class : DyldImageInfo32.class);
        if (infos == null) {
            dyldVersion = svcMemory.writeStackString(DYLD_VERSION);
            infos = loader.malloc(emulator.getPageSize(), true);
            if (emulator.is64Bit()) {
                infos.getPointer().setPointer(NOTIFICATION, createNotification(emulator));
            }
            loader.modules.values().stream().filter(module -> !module.isVirtual()).forEach(notified::add);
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

    /**
     * The function that dyld calls with new images, and that does nothing: debuggers and Frida have a breakpoint or a hook there, or put
     * their own function in its place.
     *
     * @return in memory of its own, which the guest can change
     */
    private UnidbgPointer createNotification(Emulator<?> emulator) {
        UnidbgPointer function = UnidbgPointer.pointer(emulator, loader.mmap2(0, emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC, MachO.MAP_PRIVATE | MachO.MAP_ANONYMOUS, -1, 0));
        for (int i = 0; i < 8; i++) { // a hook replaces some instructions
            Objects.requireNonNull(function).setInt(i * 4L, NOP);
        }
        function.setInt(32, RET);
        return function;
    }

    /**
     * @param modules each after those it needs
     * @return the call that tells of those of them that are new, once somebody has asked for the images
     */
    List<long[]> getNotifications(Emulator<?> emulator, Collection<MachOModule> modules) {
        if (infos == null || emulator.is32Bit()) {
            return Collections.emptyList();
        }
        List<MachOModule> added = modules.stream().filter(module -> !module.isVirtual() && notified.add(module)).collect(Collectors.toList());
        if (added.isEmpty()) {
            return Collections.emptyList();
        }
        UnidbgPointer notification = update(emulator).getPointer(NOTIFICATION);
        return Collections.singletonList(loader.imageStates.createAddingCall(notification, added));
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

        MachOModule libdyld = (MachOModule) loader.findModule("libdyld.dylib");
        DyldAllImageInfos64 all = new DyldAllImageInfos64(pointer);
        all.version = 14;
        all.infoArrayCount = modules.size();
        all.infoArray = UnidbgPointer.nativeValue(images.getPointer());
        all.notification = pointer.getLong(NOTIFICATION);
        all.libSystemInitialized = Constants.YES;
        if (libdyld != null) { // Java plays dyld, this has no other image
            all.dyldImageLoadAddress = libdyld.machHeader;
            all.dyldPath = UnidbgPointer.nativeValue(libdyld.createPathMemory(svcMemory));
        }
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
