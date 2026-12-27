package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.PointerNumber;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class MachOModuleInit extends InitFunction {

    private static final Logger log = LoggerFactory.getLogger(MachOModuleInit.class);

    private final ProgramArguments program;
    private final UnidbgPointer vars;
    private final String kind;

    /**
     * @param kind for the log, what tells of the function: a pointer or an offset in a section, or a load command
     */
    MachOModuleInit(MachOModule module, ProgramArguments program, UnidbgPointer vars, String kind, long address) {
        super(module.base, module.name, address);
        this.program = program;
        this.vars = vars;
        this.kind = kind;
    }

    @Override
    public long getAddress() {
        return address;
    }

    /**
     * initializer(int argc, const char* argv[], const char* envp[], const char* apple[], const struct ProgramVars* vars)
     */
    public long call(Emulator<?> emulator) {
        log.debug("[{}]Call{}Function: 0x{}", libName, kind, Long.toHexString(address));
        long start = System.currentTimeMillis();
        emulator.eFunc(address, program.argc, new PointerNumber(program.argv), new PointerNumber(program.envp), new PointerNumber(program.apple), new PointerNumber(vars));
        if (log.isDebugEnabled()) {
            System.err.println("[" + libName + "]Call" + kind + "Function: 0x" + Long.toHexString(address) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        }
        return address;
    }

}
