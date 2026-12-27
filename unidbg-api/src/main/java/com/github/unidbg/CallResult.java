package com.github.unidbg;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * What a function returned. Its type is not known here, so ask for that which it has: {@link #intValue()} for an int, as the rest of
 * the register can be anything, and {@link #doubleValue()} for a double, which comes in another register than a long.
 */
public final class CallResult extends Number {

    /**
     * To be called before anything else runs in the guest.
     *
     * @param function what was called, for the exception
     * @param result   what emulating it gave
     * @throws IllegalStateException when it did not return
     */
    public static CallResult of(Emulator<?> emulator, String function, Number result) {
        if (result instanceof EndedCall) {
            throw ((EndedCall) result).toException(function);
        }
        Backend backend = emulator.getBackend();
        byte[] vector = emulator.is64Bit() ? backend.reg_read_vector(Arm64Const.UC_ARM64_REG_Q0) : ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(result.longValue()).array();
        return new CallResult(emulator, result.longValue(), vector);
    }

    private final Emulator<?> emulator;
    private final long value;
    private final byte[] floating;

    private CallResult(Emulator<?> emulator, long value, byte[] floating) {
        this.emulator = emulator;
        this.value = value;
        this.floating = floating;
    }

    @Override
    public int intValue() {
        return (int) value;
    }

    /**
     * Of a 32-bit function only for one that returns 64 bits.
     */
    @Override
    public long longValue() {
        return value;
    }

    @Override
    public float floatValue() {
        return ByteBuffer.wrap(floating).order(ByteOrder.LITTLE_ENDIAN).getFloat();
    }

    @Override
    public double doubleValue() {
        return ByteBuffer.wrap(floating).order(ByteOrder.LITTLE_ENDIAN).getDouble();
    }

    /**
     * @return null for NULL
     */
    public UnidbgPointer getPointer() {
        return UnidbgPointer.pointer(emulator, this);
    }

    /**
     * @return the string that ends with a NUL, null for NULL
     */
    public String getString() {
        UnidbgPointer pointer = getPointer();
        return pointer == null ? null : pointer.getString(0);
    }

    /**
     * @return null for NULL
     */
    public byte[] getBytes(int length) {
        UnidbgPointer pointer = getPointer();
        return pointer == null ? null : pointer.getByteArray(0, length);
    }

    @Override
    public String toString() {
        return "0x" + Long.toHexString(value);
    }

}
