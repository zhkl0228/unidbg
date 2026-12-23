package com.github.unidbg.arm.backend;

/**
 * A code hook that only looks. It reads registers x0-x30 (and their w halves), sp, pc and nzcv, may read memory,
 * writes no register nor memory, and does not stop the emulation.
 * <p>
 * A backend may then record the steps and call the hook after they ran, with the registers as each instruction saw
 * them; memory reads see memory as it is by then. The hypervisor backend does so, which spares it a VM exit per step,
 * and the dynarmic backend on ARM64, which spares it a call into Java per step.
 * There, reading another register or writing any while a recorded step is replayed throws.
 */
public interface ReplayableCodeHook extends CodeHook {
}
