package com.github.unidbg.ios;

import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.util.Collections;
import java.util.List;

/**
 * The functions of the Objective-C runtime that dyld calls for images.
 */
class ObjcCallbacks {

    final long mapped;
    final long init;

    ObjcCallbacks(long mapped, long init) {
        this.mapped = mapped;
        this.init = init;
    }

    /**
     * @return void (*mapped)(unsigned count, const char* const paths[], const struct mach_header* const mh[]) and what it gets
     */
    List<long[]> createMappedCalls(SvcMemory svcMemory, List<MachOModule> modules) {
        ImageArrays images = new ImageArrays(svcMemory, modules);
        return Collections.singletonList(new long[]{mapped, images.count, images.paths.peer, images.headers.peer});
    }

    /**
     * @return void (*init)(const char* path, const struct mach_header* mh), which calls the +load methods, and what it gets
     */
    long[] createInitCall(SvcMemory svcMemory, MachOModule module) {
        return new long[]{init, UnidbgPointer.nativeValue(module.createPathMemory(svcMemory)), module.machHeader};
    }

}
