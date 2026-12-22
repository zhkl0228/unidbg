package com.github.unidbg.arm.backend;

/**
 * A write hook that only looks, like a {@link ReplayableCodeHook}: a backend may record the writes and call it after
 * they ran, with the value each stored; memory is as it is by then.
 */
public interface ReplayableWriteHook extends WriteHook {
}
