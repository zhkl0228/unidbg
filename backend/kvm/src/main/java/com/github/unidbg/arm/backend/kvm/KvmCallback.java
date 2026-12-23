package com.github.unidbg.arm.backend.kvm;

public interface KvmCallback {

    int EC_UNKNOWN = 0x00; // an undefined instruction, at EL0
    int EC_INSNABORT = 0x20;
    int EC_DATAABORT = 0x24;

    int ARM_EL_ISV_SHIFT = 24;
    int ARM_EL_ISV = (1 << ARM_EL_ISV_SHIFT);

    boolean handleException(long esr, long far, long elr, long spsr, long pc);

}
