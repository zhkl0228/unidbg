package com.github.unidbg;

import com.github.unidbg.spi.InitFunction;
import com.github.unidbg.spi.InitFunctionFilter;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Queue;

/**
 * Init functions to call one after the other. Which one is next is only known when the one before has returned: that may
 * change the array they are in, as one that unpacks the library does. The listeners of the modules are told of each.
 */
public final class InitCalls {

    private static final class Call {
        final Module module;
        final InitFunctionFilter filter;
        final InitFunction function;
        Call(Module module, InitFunctionFilter filter, InitFunction function) {
            this.module = module;
            this.filter = filter;
            this.function = function;
        }
    }

    private final Emulator<?> emulator;
    private final Queue<Call> calls = new ArrayDeque<>();

    private Call running;
    private long address;

    public InitCalls(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /**
     * @param filter null when all of them are called
     */
    public void add(Module module, InitFunctionFilter filter, Collection<? extends InitFunction> functions) {
        for (InitFunction function : functions) {
            calls.add(new Call(module, filter, function));
        }
    }

    /**
     * The function that this gave before has returned, and the one that it gives now is called next.
     *
     * @return the address, 0 when there is no other
     */
    public long next() {
        if (address != 0) {
            running.module.endInitFunction(address);
            address = 0;
        }
        while (address == 0 && !calls.isEmpty()) {
            running = calls.remove();
            long function = running.function.getAddress();
            if (function != 0 && (running.filter == null || running.filter.accept(emulator, function))) {
                address = function;
                running.module.startInitFunction(address);
            }
        }
        return address;
    }

    /**
     * Calls all of them.
     */
    public void run() {
        while (next() != 0) {
            running.function.call(emulator);
        }
    }

}
