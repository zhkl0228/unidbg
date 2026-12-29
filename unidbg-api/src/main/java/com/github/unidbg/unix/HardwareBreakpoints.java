package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.Detachable;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.arm.backend.OverlapHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.Task;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The hardware breakpoints and watchpoints that the guest has the kernel set for its threads, as Frida does. Unlike a breakpoint
 * instruction, nobody sees them in the memory, and other threads run through them. They raise a signal before the instruction runs.
 */
public final class HardwareBreakpoints {

    private static final Logger log = LoggerFactory.getLogger(HardwareBreakpoints.class);

    private static final int MAX_ACCESS = 8; // that a hook gets a larger one in parts of

    private static final class ThreadRegisters {

        private final GuestProcess process;
        private final Task thread;
        private final DebugRegisters registers;

        ThreadRegisters(GuestProcess process, Task thread, DebugRegisters registers) {
            this.process = process;
            this.thread = thread;
            this.registers = registers;
        }

        /**
         * The main thread goes on with the next call of Java.
         */
        boolean hasEnded() {
            return process.isEnded() || !thread.isMainThread() && thread.isFinish();
        }
    }

    /**
     * What has a hook, for all threads that have it.
     */
    private static final class Location {

        private final long begin;
        private final long end;
        private final int access; // 0 for a breakpoint

        Location(long begin, long end, int access) {
            this.begin = begin;
            this.end = end;
            this.access = access;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Location && begin == ((Location) other).begin && end == ((Location) other).end && access == ((Location) other).access;
        }

        @Override
        public int hashCode() {
            return Objects.hash(begin, end, access);
        }
    }

    private abstract static class Trap implements Detachable {

        private UnHook unHook;

        @Override
        public void onAttach(UnHook unHook) {
            this.unHook = unHook;
        }

        @Override
        public void detach() {
            unHook.unhook();
        }
    }

    private final class Breakpoint extends Trap implements CodeHook {
        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            DebugRegisters registers = findCurrent();
            if (registers != null && registers.breaksAt(address)) {
                backend.emu_stop();
                throw new GuestFaultException("Hardware breakpoint at 0x" + Long.toHexString(address), null, GuestFaultException.Kind.HARDWARE_BREAKPOINT, null, address);
            }
        }
    }

    private abstract static class Watchpoint extends Trap implements OverlapHook {

        private final long begin;

        Watchpoint(Location location) {
            this.begin = location.begin;
        }

        @Override
        public final long getWatchedBegin() {
            return begin;
        }
    }

    private final class LoadWatchpoint extends Watchpoint implements ReadHook {

        LoadWatchpoint(Location location) {
            super(location);
        }

        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            DebugRegisters registers = findCurrent();
            if (registers != null && registers.watches(address, size, DebugRegisters.LOAD)) {
                stop(backend, EventMemHook.UnmappedType.Read, address, null);
            }
        }
    }

    private final class StoreWatchpoint extends Watchpoint implements WriteHook {

        StoreWatchpoint(Location location) {
            super(location);
        }

        @Override
        public void hook(Backend backend, long address, int size, long value, Object user) {
            DebugRegisters registers = findCurrent();
            if (registers != null && registers.watches(address, size, DebugRegisters.STORE)) {
                stop(backend, EventMemHook.UnmappedType.Write, address, backend.mem_read(address, size));
            }
        }
    }

    private static void stop(Backend backend, EventMemHook.UnmappedType access, long address, byte[] data) {
        WatchpointException e = new WatchpointException(backend, access, address, data);
        backend.emu_stop();
        throw e;
    }

    private final Emulator<?> emulator;
    private final Map<Integer, ThreadRegisters> threads = new HashMap<>();
    private final Map<Location, Trap> traps = new HashMap<>();

    HardwareBreakpoints(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    private GuestProcess getProcess() {
        return emulator.getThreadDispatcher().getProcesses().getCurrent();
    }

    private int getThreadId(Task thread) {
        return thread.isMainThread() ? getProcess().getPid() : thread.getId();
    }

    private DebugRegisters findCurrent() {
        return find(emulator.get(Task.TASK_KEY));
    }

    private DebugRegisters find(Task thread) {
        ThreadRegisters registers = threads.get(getThreadId(thread));
        return registers == null ? null : registers.registers;
    }

    /**
     * @param thread of the current process
     * @return its registers, to change them and give them to {@link #set(Task, DebugRegisters)}
     */
    public DebugRegisters get(Task thread) {
        DebugRegisters copy = new DebugRegisters(), registers = find(thread);
        if (registers != null) {
            System.arraycopy(registers.breakpointAddresses, 0, copy.breakpointAddresses, 0, DebugRegisters.COUNT);
            System.arraycopy(registers.breakpointControls, 0, copy.breakpointControls, 0, DebugRegisters.COUNT);
            System.arraycopy(registers.watchpointAddresses, 0, copy.watchpointAddresses, 0, DebugRegisters.COUNT);
            System.arraycopy(registers.watchpointControls, 0, copy.watchpointControls, 0, DebugRegisters.COUNT);
        }
        return copy;
    }

    /**
     * @param thread of the current process
     * @return false when the backend cannot have that many, and the thread has those it had
     */
    public boolean set(Task thread, DebugRegisters registers) {
        int tid = getThreadId(thread);
        threads.values().removeIf(ThreadRegisters::hasEnded);
        ThreadRegisters previous = threads.put(tid, new ThreadRegisters(getProcess(), thread, registers));
        try {
            updateTraps();
            return true;
        } catch (UnsupportedOperationException e) { // a hypervisor has those of the CPU, some of which the hooks of the host may take
            log.warn("The backend has no more hardware breakpoints or watchpoints: {}", e.getMessage());
            if (previous == null) {
                threads.remove(tid);
            } else {
                threads.put(tid, previous);
            }
            updateTraps();
            return false;
        }
    }

    private void updateTraps() {
        Set<Location> locations = new HashSet<>();
        for (ThreadRegisters thread : threads.values()) {
            addLocations(thread.registers, locations);
        }
        traps.entrySet().removeIf(entry -> {
            if (locations.contains(entry.getKey())) {
                return false;
            }
            entry.getValue().detach();
            return true;
        });
        locations.removeAll(traps.keySet());
        for (Location location : locations) {
            traps.put(location, addTrap(location));
        }
    }

    private static void addLocations(DebugRegisters registers, Set<Location> locations) {
        for (int i = 0; i < DebugRegisters.COUNT; i++) {
            if (registers.isBreakpoint(i)) {
                locations.add(new Location(registers.breakpointAddresses[i], registers.breakpointAddresses[i], 0));
            }
            for (int access : new int[]{DebugRegisters.LOAD, DebugRegisters.STORE}) {
                if (registers.isWatchpoint(i, access)) {
                    locations.add(new Location(registers.getWatchedBegin(i), registers.getWatchedEnd(i), access));
                }
            }
        }
    }

    private Trap addTrap(Location location) {
        Backend backend = emulator.getBackend();
        long firstAccess = location.begin - MAX_ACCESS + 1; // that reaches the bytes
        switch (location.access) {
            case DebugRegisters.LOAD: {
                LoadWatchpoint watchpoint = new LoadWatchpoint(location);
                backend.hook_add_new(watchpoint, firstAccess, location.end, null);
                return watchpoint;
            }
            case DebugRegisters.STORE: {
                StoreWatchpoint watchpoint = new StoreWatchpoint(location);
                backend.hook_add_new(watchpoint, firstAccess, location.end, null);
                return watchpoint;
            }
            default: {
                Breakpoint breakpoint = new Breakpoint();
                backend.hook_add_new(breakpoint, location.begin, location.end, null);
                return breakpoint;
            }
        }
    }

}
