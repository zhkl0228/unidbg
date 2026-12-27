package com.github.unidbg;

import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * The call of a function with values of Java:
 * <ul>
 *     <li>a number is of the type that it has in Java: a <code>long</code> takes two registers of a 32-bit function, and a
 *     <code>double</code> goes where one goes</li>
 *     <li>a <code>String</code> is one that ends with a NUL</li>
 *     <li>a <code>byte[]</code> has afterwards what the function stored to it</li>
 *     <li>what has a pointer, such as a {@link UnidbgPointer}, a structure or the result of another call</li>
 * </ul>
 * The strings and the arrays are only there as long as the call runs.
 */
public final class GuestCall {

    private static final int STACK_LIMIT = 0x4000; // larger arrays get memory of their own

    /**
     * @param function its name, for the exception
     * @param args     null for one that is null
     * @throws IllegalStateException when the function does not return, with the reason as its cause
     */
    public static CallResult call(Emulator<?> emulator, String function, long address, Object... args) {
        return emulator.callGuest(() -> new GuestCall(emulator).run(function, address, args == null ? new Object[1] : args));
    }

    private final Emulator<?> emulator;
    private final Memory memory;
    private final Map<byte[], UnidbgPointer> arrays = new IdentityHashMap<>();
    private final List<MemoryBlock> blocks = new ArrayList<>();

    private GuestCall(Emulator<?> emulator) {
        this.emulator = emulator;
        this.memory = emulator.getMemory();
    }

    private CallResult run(String function, long address, Object[] args) {
        long sp = memory.getStackPoint();
        try {
            Object[] arguments = new Object[args.length];
            for (int i = 0; i < args.length; i++) {
                arguments[i] = toGuest(args[i]);
            }
            CallResult result = CallResult.of(emulator, function, Module.emulateFunction(emulator, address, arguments));
            arrays.forEach((array, pointer) -> pointer.read(0, array, 0, array.length));
            return result;
        } finally {
            blocks.forEach(MemoryBlock::free);
            memory.setStackPoint(sp);
        }
    }

    private Object toGuest(Object arg) {
        if (arg instanceof String) {
            return memory.writeStackString((String) arg);
        }
        if (arg instanceof byte[]) {
            return arrays.computeIfAbsent((byte[]) arg, this::copy);
        }
        if (arg instanceof Boolean) {
            return (Boolean) arg ? 1 : 0;
        }
        return arg instanceof Character ? (Object) (int) (Character) arg : arg;
    }

    private UnidbgPointer copy(byte[] array) {
        if (array.length <= STACK_LIMIT) {
            return memory.writeStackBytes(array);
        }
        MemoryBlock block = memory.malloc(array.length, true);
        blocks.add(block);
        block.getPointer().write(array);
        return block.getPointer();
    }

}
