package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.SvcMemory;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ElfSymbol;

import java.io.IOException;
import java.util.Collection;
import java.util.List;

/**
 * A relocation for a thread local variable, which has no address but a place in the block of each thread.
 */
class ThreadLocalSymbol extends ModuleSymbol {

    private final ThreadLocals threadLocals;
    private final int type;
    private final ThreadLocals.Segment segment;

    ThreadLocalSymbol(ThreadLocals threadLocals, int type, ThreadLocals.Segment segment, String soName, ElfSymbol symbol, Pointer relocationAddr, String toSoName, long offset) {
        super(soName, symbol, relocationAddr, toSoName, 0, offset, true);
        this.threadLocals = threadLocals;
        this.type = type;
        this.segment = segment;
    }

    private ThreadLocalSymbol resolve(ThreadLocals.Segment segment, String toSoName, long value) {
        return new ThreadLocalSymbol(threadLocals, type, segment, soName, symbol, relocationAddr, toSoName, value + offset);
    }

    @Override
    ModuleSymbol resolve(Collection<Module> modules, boolean resolveWeak, List<HookListener> listeners, SvcMemory svcMemory) throws IOException {
        for (Module m : modules) {
            LinuxModule module = (LinuxModule) m;
            ElfSymbol elfSymbol = module.getELFSymbolByName(symbol.getName());
            if (elfSymbol != null && !elfSymbol.isUndef()) {
                return resolve(module.threadLocalSegment, module.name, elfSymbol.value);
            }
        }
        return resolveWeak && symbol.getBinding() == ElfSymbol.BINDING_WEAK ? resolve(ThreadLocals.Segment.NONE, "0", 0) : null;
    }

    @Override
    void relocation(Emulator<?> emulator, LinuxModule owner) {
        threadLocals.relocate(type, relocationAddr, segment, offset);
    }

}
