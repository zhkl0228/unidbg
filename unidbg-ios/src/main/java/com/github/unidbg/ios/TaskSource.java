package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.mach.TaskRequests;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.ios.struct.sysctl.DyldAllImageInfos64;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.unix.HardwareBreakpoints;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * What the emulator has the kernel tell of the process and of the device.
 */
final class TaskSource implements TaskRequests.Source {

    private final Emulator<?> emulator;
    private final DarwinSyscallHandler handler;

    TaskSource(Emulator<?> emulator, DarwinSyscallHandler handler) {
        this.emulator = emulator;
        this.handler = handler;
    }

    @Override
    public ThreadPort getThreadPort(int tid) {
        return handler.findThreadPort(tid);
    }

    @Override
    public int[] getAuditToken() {
        return handler.getMessenger(emulator).getAuditToken();
    }

    @Override
    public long getDispatchQueueOffset() {
        return handler.dispatchQueueOffset;
    }

    @Override
    public UnidbgPointer getImageInfos() {
        return ((MachOLoader) emulator.getMemory()).updateAllImageInfos();
    }

    @Override
    public int getImageInfosSize() {
        return UnidbgStructure.calculateSize(DyldAllImageInfos64.class);
    }

    @Override
    public int getProcessors() {
        return handler.getHwNcpu();
    }

    @Override
    public long getMemorySize() {
        return handler.getSysctls(emulator).find("hw.memsize").getLong();
    }

    @Override
    public int getProcessorType() {
        return (int) handler.getSysctls(emulator).find("hw.cputype").getLong();
    }

    @Override
    public int getProcessorSubtype() {
        return (int) handler.getSysctls(emulator).find("hw.cpusubtype").getLong();
    }

    /**
     * vm.loadavg is a struct loadavg: three numbers, and as a long what they are scaled by.
     */
    @Override
    public int[] getLoads() {
        ByteBuffer average = ByteBuffer.wrap(handler.getSysctls(emulator).find("vm.loadavg").getValue()).order(ByteOrder.LITTLE_ENDIAN);
        long scale = average.getLong(16);
        int[] loads = new int[3];
        for (int i = 0; i < loads.length; i++) {
            loads[i] = (int) (average.getInt(i * 4) * 1000L / scale);
        }
        return loads;
    }

    @Override
    public long toTicks(long nanos) {
        return MachTime.toTicks(nanos);
    }

    @Override
    public int getKernelVersion() {
        return DarwinSyscallHandler.getKernelVersion(emulator);
    }

    @Override
    public boolean isShared(long address) {
        return ((MachOLoader) emulator.getMemory()).isInSharedCache(address);
    }

    @Override
    public HardwareBreakpoints getHardwareBreakpoints() {
        return handler.getHardwareBreakpoints(emulator);
    }

}
