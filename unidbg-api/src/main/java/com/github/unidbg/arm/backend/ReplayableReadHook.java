package com.github.unidbg.arm.backend;

/**
 * A read hook that only looks, like a {@link ReplayableCodeHook}: a backend may record the reads and call it after
 * they ran. Reading the bytes read then gives them as they were read; other memory is as it is by then.
 */
public interface ReplayableReadHook extends ReadHook {
}
