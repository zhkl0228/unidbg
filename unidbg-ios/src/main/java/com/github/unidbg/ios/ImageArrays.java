package com.github.unidbg.ios;

import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;

import java.util.List;

/**
 * What dyld tells of several images at once: an array of the addresses of their headers and one of their paths.
 */
final class ImageArrays {

    final int count;
    final UnidbgPointer headers;
    final UnidbgPointer paths;

    ImageArrays(SvcMemory svcMemory, List<MachOModule> modules) {
        this.count = modules.size();
        this.headers = svcMemory.allocate(16 * count, "dyld images");
        this.paths = headers.share(8L * count, 0);
        for (int i = 0; i < count; i++) {
            MachOModule module = modules.get(i);
            headers.setLong(i * 8L, module.machHeader);
            paths.setPointer(i * 8L, module.createPathMemory(svcMemory));
        }
    }

}
