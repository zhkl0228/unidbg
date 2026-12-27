package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.PointerNumber;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class MachOModuleInit extends InitFunction {

    private static final Logger log = LoggerFactory.getLogger(MachOModuleInit.class);

    private final ProgramArguments program;
    private final UnidbgPointer vars;
    private final String kind;
    private final UnidbgPointer pointer;

    /**
     * @param kind    for the log, what tells of the function: a pointer or an offset in a section, or a load command
     * @param address by the file
     * @param pointer to the address in memory, null when it is not there
     */
    MachOModuleInit(MachOModule module, ProgramArguments program, UnidbgPointer vars, String kind, long address, UnidbgPointer pointer) {
        super(module.base, module.name, address);
        this.program = program;
        this.vars = vars;
        this.kind = kind;
        this.pointer = pointer;
    }

    /**
     * An initializer before this one may change it.
     */
    @Override
    public long getAddress() {
        if (pointer == null) {
            return address;
        }
        Pointer function = pointer.getPointer(0);
        if (function == null) { // dyld does not go on then either
            throw new IllegalStateException("The initializer that " + pointer + " points to is 0x0 in " + libName);
        }
        return UnidbgPointer.nativeValue(function);
    }

    long getAddressInFile() {
        return address;
    }

    /**
     * initializer(int argc, const char* argv[], const char* envp[], const char* apple[], const struct ProgramVars* vars)
     */
    public long call(Emulator<?> emulator) {
        long address = getAddress();
        log.debug("[{}]Call{}Function: 0x{}", libName, kind, Long.toHexString(address));
        long start = System.currentTimeMillis();
        emulator.eFunc(address, program.argc, new PointerNumber(program.argv), new PointerNumber(program.envp), new PointerNumber(program.apple), new PointerNumber(vars));
        if (log.isDebugEnabled()) {
            System.err.println("[" + libName + "]Call" + kind + "Function: 0x" + Long.toHexString(address) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        }
        return address;
    }

}
