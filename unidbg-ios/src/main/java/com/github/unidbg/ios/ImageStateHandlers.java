package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The functions that were given to dyld_register_image_state_change_handler. That is how libdyld and the Objective-C runtime
 * learn of images up to iOS 9.
 */
final class ImageStateHandlers {

    private static final Logger log = LoggerFactory.getLogger(ImageStateHandlers.class);

    private static final int dyld_image_state_bound = 40;
    private static final int dyld_image_state_dependents_initialized = 45; // Only single notification for this
    private static final int dyld_image_state_terminated = 60; // Only single notification for this

    private static final int dyld_image_adding = 0; // enum dyld_image_mode

    private static final int MH_MAGIC = 0xfeedface;
    private static final int MH_MAGIC_64 = 0xfeedfacf;
    private static final int MH_EXECUTE = 2;
    private static final int MACH_HEADER_SIZE = 32;

    private static final class Image {

        final UnidbgPointer header;
        final UnidbgPointer path;

        Image(UnidbgPointer header, UnidbgPointer path) {
            this.header = header;
            this.path = path;
        }

        @Override
        public String toString() {
            return path.getString(0);
        }
    }

    private final Emulator<?> emulator;
    private final Map<UnidbgPointer, Set<MachOModule>> boundHandlers = new LinkedHashMap<>(); // with the images that each knows
    private final Map<UnidbgPointer, Set<MachOModule>> initializedHandlers = new LinkedHashMap<>();
    private final Set<MachOModule> bound = new HashSet<>();

    ImageStateHandlers(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /**
     * @return gives this back what the current process has now
     */
    Runnable save() {
        Runnable bound = save(boundHandlers), initialized = save(initializedHandlers);
        Set<MachOModule> modules = new HashSet<>(this.bound);
        return () -> {
            bound.run();
            initialized.run();
            this.bound.clear();
            this.bound.addAll(modules);
        };
    }

    private static Runnable save(Map<UnidbgPointer, Set<MachOModule>> handlers) {
        Map<UnidbgPointer, Set<MachOModule>> copy = new LinkedHashMap<>();
        handlers.forEach((handler, known) -> copy.put(handler, new HashSet<>(known)));
        return () -> {
            handlers.clear();
            handlers.putAll(copy);
        };
    }

    /**
     * @param batch  whether one call may be for several images
     * @param loaded each after those it needs
     * @return the calls for the images that are there already
     */
    List<long[]> register(int state, boolean batch, UnidbgPointer handler, Collection<MachOModule> loaded) {
        log.debug("register state={}, batch={}, handler={}", state, batch, handler);
        if (batch && state == dyld_image_state_bound) {
            boundHandlers.putIfAbsent(handler, new HashSet<>());
            return getBoundCalls(loaded);
        }
        if (!batch && state == dyld_image_state_dependents_initialized) {
            initializedHandlers.putIfAbsent(handler, new HashSet<>());
            return Collections.emptyList(); // is called right before an image is initialized
        }
        if (!batch && state == dyld_image_state_terminated) {
            return Collections.emptyList(); // there is no image that goes
        }
        throw new UnsupportedOperationException("dyld_register_image_state_change_handler state=" + state + ", batch=" + batch + ", handler=" + handler);
    }

    /**
     * @param modules each after those it needs
     * @return the calls for those that a handler does not know yet
     */
    List<long[]> getBoundCalls(Collection<MachOModule> modules) {
        List<long[]> calls = new ArrayList<>();
        boundHandlers.forEach((handler, known) -> {
            boolean first = known.isEmpty();
            List<Image> images = new ArrayList<>();
            for (MachOModule module : modules) {
                if (!module.isVirtual() && known.add(module)) {
                    bound.add(module);
                    images.add(createImage(module));
                }
            }
            if (!images.isEmpty()) {
                Collections.reverse(images); // a device has the one that needs the others first
                if (first && modules.stream().noneMatch(module -> module.executable)) {
                    images.add(0, createProgram());
                }
                calls.add(createCall(handler, dyld_image_state_bound, images));
            }
        });
        return calls;
    }

    /**
     * @param module will be initialized next
     */
    List<long[]> getInitializedCalls(MachOModule module) {
        List<long[]> calls = new ArrayList<>();
        initializedHandlers.forEach((handler, known) -> {
            if (bound.contains(module) && known.add(module)) {
                calls.add(createCall(handler, dyld_image_state_dependents_initialized, Collections.singletonList(createImage(module))));
            }
        });
        return calls;
    }

    private Image createImage(MachOModule module) {
        return new Image(UnidbgPointer.pointer(emulator, module.machHeader), module.createPathMemory(emulator.getSvcMemory()));
    }

    /**
     * Every process has a program, by which libxpc finds its path up to iOS 8. Here nobody may have loaded one.
     *
     * @return an image with nothing but the header
     */
    private Image createProgram() {
        UnidbgPointer header = emulator.getSvcMemory().allocate(MACH_HEADER_SIZE, "mach_header");
        header.setInt(0, emulator.is64Bit() ? MH_MAGIC_64 : MH_MAGIC);
        header.setInt(12, MH_EXECUTE);
        return new Image(header, emulator.getSvcMemory().writeStackString(emulator.getProcessName()));
    }

    /**
     * @param notification of struct dyld_all_image_infos, which has the parameters of a handler
     * @param added        each after those it needs
     */
    long[] createAddingCall(UnidbgPointer notification, List<MachOModule> added) {
        return createCall(notification, dyld_image_adding, added.stream().map(this::createImage).collect(Collectors.toList()));
    }

    /**
     * const char* (*dyld_image_state_change_handler)(enum dyld_image_states state, uint32_t infoCount, const struct dyld_image_info info[])
     */
    private long[] createCall(UnidbgPointer handler, int state, List<Image> images) {
        log.debug("createCall handler={}, state={}, images={}", handler, state, images);
        int pointerSize = emulator.getPointerSize();
        UnidbgPointer infos = emulator.getSvcMemory().allocate(3 * pointerSize * images.size(), "dyld_image_info");
        UnidbgPointer info = infos;
        for (Image image : images) { // the last field is imageFileModDate
            info.setPointer(0, image.header);
            info.setPointer(pointerSize, image.path);
            info = info.share(3L * pointerSize, 0);
        }
        return new long[]{handler.peer, state, images.size(), infos.peer};
    }

}
