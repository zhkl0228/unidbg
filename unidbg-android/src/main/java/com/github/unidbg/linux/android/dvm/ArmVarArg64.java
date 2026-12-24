package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.context.RegisterContext;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * A float is passed as a double. What the general and the vector registers do not hold any more is on the stack, in one order.
 */
class ArmVarArg64 extends ArmVarArg {

    private static final int REGISTERS = 8;

    private final Emulator<?> emulator;
    private final RegisterContext context;
    private int register;
    private int vector;
    private int stack;

    ArmVarArg64(Emulator<?> emulator, BaseVM vm, DvmMethod method, int firstArg) {
        super(vm, method);

        this.emulator = emulator;
        this.context = emulator.getContext();
        this.register = firstArg;
        for (Shorty shorty : shorties) {
            switch (shorty.getType()) {
                case 'L':
                case 'B':
                case 'C':
                case 'I':
                case 'S':
                case 'Z': {
                    args.add((int) nextLong());
                    break;
                }
                case 'D': {
                    args.add(nextDouble());
                    break;
                }
                case 'F': {
                    args.add((float) nextDouble());
                    break;
                }
                case 'J': {
                    args.add(nextLong());
                    break;
                }
                default:
                    throw new IllegalStateException("c=" + shorty.getType());
            }
        }
    }

    private long nextLong() {
        return register < REGISTERS ? context.getLongByReg(Arm64Const.UC_ARM64_REG_X0 + register++) : nextOnStack();
    }

    private double nextDouble() {
        if (vector < REGISTERS) {
            byte[] value = emulator.getBackend().reg_read_vector(Arm64Const.UC_ARM64_REG_Q0 + vector++);
            return ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getDouble();
        }
        return Double.longBitsToDouble(nextOnStack());
    }

    private long nextOnStack() {
        return context.getStackPointer().getLong(8L * stack++);
    }

}
