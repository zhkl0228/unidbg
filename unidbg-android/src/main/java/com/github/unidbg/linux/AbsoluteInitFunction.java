package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class AbsoluteInitFunction extends InitFunction {

    private static final Logger log = LoggerFactory.getLogger(AbsoluteInitFunction.class);

    private final Emulator<?> emulator;
    private final UnidbgPointer pointer;

    /**
     * @param pointer to its address
     */
    AbsoluteInitFunction(Emulator<?> emulator, long load_base, String libName, UnidbgPointer pointer) {
        super(load_base, libName, 0);
        this.emulator = emulator;
        this.pointer = pointer;
    }

    @Override
    public long getAddress() { // It is relocated after this was created, and an init function before this one may change it
        long address = UnidbgPointer.nativeValue(pointer.getPointer(0));
        return LinuxModule.isFunction(emulator, address) ? address : 0;
    }

    @Override
    public long call(Emulator<?> emulator) {
        long address = getAddress();
        log.debug("[{}]CallInitFunction: 0x{}", libName, Long.toHexString(address));
        long start = System.currentTimeMillis();

        emulator.eFunc(address, ((AndroidElfLoader) emulator.getMemory()).getInitArguments());
        if (log.isDebugEnabled()) {
            System.err.println("[" + libName + "]CallInitFunction: 0x" + Long.toHexString(address) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        }
        return address;
    }

}
