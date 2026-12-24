package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;

/**
 * The arguments of a function that native code passes them to one by one.
 */
public abstract class ArmVarArg extends VarArg {

    /**
     * @param firstArg the index of the first of them among the arguments of the function.
     */
    static VarArg create(Emulator<?> emulator, BaseVM vm, DvmMethod method, int firstArg) {
        return emulator.is64Bit() ? new ArmVarArg64(emulator, vm, method, firstArg) : new ArmVarArg32(emulator, vm, method, firstArg);
    }

    protected ArmVarArg(BaseVM vm, DvmMethod method) {
        super(vm, method);
    }

}
