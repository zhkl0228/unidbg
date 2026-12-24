package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.context.RegisterContext;
import unicorn.ArmConst;

/**
 * A float is passed as a double, and what has 64 bits starts at an even register or at a multiple of 8 on the stack.
 */
class ArmVarArg32 extends ArmVarArg {

    private static final int REGISTERS = 4;

    private final RegisterContext context;
    private int index;

    ArmVarArg32(Emulator<?> emulator, BaseVM vm, DvmMethod method, int firstArg) {
        super(vm, method);

        this.context = emulator.getContext();
        this.index = firstArg;
        for (Shorty shorty : shorties) {
            switch (shorty.getType()) {
                case 'L':
                case 'B':
                case 'C':
                case 'I':
                case 'S':
                case 'Z': {
                    args.add(nextInt());
                    break;
                }
                case 'D': {
                    args.add(Double.longBitsToDouble(nextLong()));
                    break;
                }
                case 'F': {
                    args.add((float) Double.longBitsToDouble(nextLong()));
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

    private int nextInt() {
        int arg = index++;
        return arg < REGISTERS ? context.getIntByReg(ArmConst.UC_ARM_REG_R0 + arg) : context.getStackPointer().getInt((arg - REGISTERS) * 4L);
    }

    private long nextLong() {
        if (index % 2 != 0) {
            index++;
        }
        return (nextInt() & 0xffffffffL) | ((long) nextInt() << 32);
    }

}
