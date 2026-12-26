package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.memory.SvcMemory;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;

/**
 * The functions of os_unfair_lock and os_unfair_recursive_lock, which libsystem_platform has since iOS 10. The word of a
 * lock is 0 while it is free, else the port of the thread that has it. The recursive one has a count behind that, of how
 * many times more its thread has locked it. A device ends a program that uses them wrongly; here that is a warning.
 */
class UnfairLocks {

    private static final Logger log = LoggerFactory.getLogger(UnfairLocks.class);

    private static final int COUNT = 4;

    private interface Call {
        int apply(Emulator<?> emulator, Pointer lock, int owner);
    }

    private final Map<String, Call> calls = new HashMap<>();
    private final Map<String, Long> functions = new HashMap<>();

    UnfairLocks() {
        calls.put("_os_unfair_lock_lock", UnfairLocks::lock);
        calls.put("_os_unfair_lock_lock_with_options", UnfairLocks::lock);
        calls.put("_os_unfair_lock_lock_with_flags", UnfairLocks::lock);
        calls.put("_os_unfair_lock_trylock", (emulator, lock, owner) -> tryLock(lock, owner) ? 1 : 0);
        calls.put("_os_unfair_lock_unlock", UnfairLocks::unlock);
        calls.put("_os_unfair_lock_assert_owner", (emulator, lock, owner) -> {
            if (lock.getInt(0) != owner) {
                warn(emulator, "is not that of the thread, as os_unfair_lock_assert_owner expects", lock, owner);
            }
            return 0;
        });
        calls.put("_os_unfair_lock_assert_not_owner", (emulator, lock, owner) -> {
            if (lock.getInt(0) == owner) {
                warn(emulator, "is that of the thread, which os_unfair_lock_assert_not_owner does not expect", lock, owner);
            }
            return 0;
        });
        calls.put("_os_unfair_recursive_lock_lock_with_options", (emulator, lock, owner) -> tryLockAgain(lock, owner) ? 0 : lock(emulator, lock, owner));
        calls.put("_os_unfair_recursive_lock_trylock", (emulator, lock, owner) -> tryLockAgain(lock, owner) || tryLock(lock, owner) ? 1 : 0);
        calls.put("_os_unfair_recursive_lock_unlock", UnfairLocks::unlockOnce);
        calls.put("_os_unfair_recursive_lock_tryunlock4objc", (emulator, lock, owner) -> lock.getInt(0) == owner ? unlockOnce(emulator, lock, owner) + 1 : 0);
    }

    /**
     * @return the address of the function, 0 when it is none of these
     */
    long hook(SvcMemory svcMemory, String symbolName) {
        Call call = calls.get(symbolName);
        if (call == null) {
            return 0;
        }
        return functions.computeIfAbsent(symbolName, name -> svcMemory.registerSvc(new Arm64Svc(name.substring(1)) {
            @Override
            public long handle(Emulator<?> emulator) {
                RegisterContext context = emulator.getContext();
                Pointer lock = context.getPointerArg(0);
                int owner = ((DarwinSyscallHandler) emulator.getSyscallHandler()).getLockOwner(emulator);
                if (log.isDebugEnabled()) {
                    log.debug("{} lock={}, word=0x{}, owner=0x{}, LR={}", getName(), lock, Integer.toHexString(lock.getInt(0)), Integer.toHexString(owner), context.getLRPointer());
                }
                return call.apply(emulator, lock, owner);
            }
        }).peer);
    }

    private static void warn(Emulator<?> emulator, String message, Pointer lock, int owner) {
        log.warn("os_unfair_lock {} {}: word=0x{}, thread=0x{}, LR={}", lock, message, Integer.toHexString(lock.getInt(0)), Integer.toHexString(owner), emulator.getContext().getLRPointer());
    }

    private static int lock(Emulator<?> emulator, Pointer lock, int owner) {
        if (lock.getInt(0) == owner) {
            warn(emulator, "is locked again by the thread that has it", lock, owner);
        } else if (!tryLock(lock, owner)) {
            ((DarwinSyscallHandler) emulator.getSyscallHandler()).waitForLock(emulator, lock, owner);
        }
        return 0;
    }

    private static boolean tryLock(Pointer lock, int owner) {
        if (lock.getInt(0) != 0) {
            return false;
        }
        lock.setInt(0, owner);
        return true;
    }

    private static int unlock(Emulator<?> emulator, Pointer lock, int owner) {
        if (lock.getInt(0) != owner) {
            warn(emulator, "is unlocked by a thread that does not have it", lock, owner);
        }
        lock.setInt(0, 0);
        return 0;
    }

    private static boolean tryLockAgain(Pointer lock, int owner) {
        if (lock.getInt(0) != owner) {
            return false;
        }
        lock.setInt(COUNT, lock.getInt(COUNT) + 1);
        return true;
    }

    private static int unlockOnce(Emulator<?> emulator, Pointer lock, int owner) {
        int count = lock.getInt(COUNT);
        if (count == 0) {
            return unlock(emulator, lock, owner);
        }
        lock.setInt(COUNT, count - 1);
        return 0;
    }

}
