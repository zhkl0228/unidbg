package com.github.unidbg.arm.backend;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.hypervisor.Hypervisor;
import com.github.unidbg.arm.backend.hypervisor.HypervisorCallback;
import com.github.unidbg.arm.backend.hypervisor.HypervisorException;
import com.github.unidbg.pointer.UnidbgPointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

public abstract class HypervisorBackend extends FastBackend implements Backend, HypervisorCallback {

    private static final Logger log = LoggerFactory.getLogger(HypervisorBackend.class);

    private static final int STAGE1_TABLES_OFFSET = 0x1000;

    protected final Hypervisor hypervisor;
    private final int pageSize;

    protected HypervisorBackend(Emulator<?> emulator, Hypervisor hypervisor) throws BackendException {
        super(emulator);
        this.hypervisor = hypervisor;
        this.pageSize = HypervisorFactory.getPageSize();
        try {
            this.hypervisor.setHypervisorCallback(this);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    /**
     * The vector page: the vectors, then the native step ring handler, up to 0x1000, and the stage 1 tables of the
     * vCPU, see {@link Stage1Tables}, which only EL1 reaches as the vectors.
     */
    @Override
    public void onInitialize() {
        super.onInitialize();

        mem_map(Hypervisor.REG_VBAR_EL1, getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
        ByteBuffer buffer = ByteBuffer.allocate(getPageSize());
        buffer.order(ByteOrder.LITTLE_ENDIAN);
        while (buffer.position() < STAGE1_TABLES_OFFSET) {
            if (buffer.position() == 0x400) {
                // Not hvc #0: that is an SMCCC call, and the host answers some function ids in w0 itself instead of
                // exiting, so an svc or a step taken with such a value in x0 never reached unidbg and came back with
                // x0 = 0xffffffff (seen on macOS 27.2 with w0 = 0xc11cc271). SMCCC calls use immediate 0 only.
                buffer.putInt(0xd4000022); // hvc #1
                buffer.putInt(0xd69f03e0); // eret
                continue;
            }
            buffer.putInt(0xd4201100); // brk #0x88
        }
        buffer.put(Stage1Tables.identityMap(Hypervisor.REG_VBAR_EL1 + STAGE1_TABLES_OFFSET, Hypervisor.REG_VBAR_EL1, getPageSize()));
        UnidbgPointer ptr = Objects.requireNonNull(UnidbgPointer.pointer(emulator, Hypervisor.REG_VBAR_EL1));
        ptr.write(buffer.array());
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                return hypervisor.reg_read_vector(regId - Arm64Const.UC_ARM64_REG_Q0);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        try {
            if (vector.length != 16) {
                throw new IllegalStateException("Invalid vector size");
            }

            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                hypervisor.reg_set_vector(regId - Arm64Const.UC_ARM64_REG_Q0, vector);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        if (size < 0 || size > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("invalid size: " + size);
        }
        try {
            return hypervisor.mem_read(address, (int) size);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        try {
            return hypervisor.mem_read_value(address, size);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    protected void writeMemory(long address, byte[] bytes) throws BackendException {
        try {
            hypervisor.mem_write(address, bytes);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    protected void invalidateCode(long address, int size) {
        hypervisor.invalidate_code(address, size);
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        try {
            hypervisor.mem_map(address, size, perms);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_protect(long address, long size, int perms) throws BackendException {
        try {
            hypervisor.mem_protect(address, size, perms);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_unmap(long address, long size) throws BackendException {
        try {
            hypervisor.mem_unmap(address, size);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    protected class EventMemHookNotifier {
        private final EventMemHook callback;
        private final int type;
        private final Object user;

        public EventMemHookNotifier(EventMemHook callback, int type, Object user) {
            this.callback = callback;
            this.type = type;
            this.user = user;
        }
        public void notify(EventMemHook.UnmappedType unmappedType, long address, int size, long value) {
            int hookType;
            switch (unmappedType) {
                case Read:
                    hookType = UnicornConst.UC_HOOK_MEM_READ_UNMAPPED;
                    break;
                case Write:
                    hookType = UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED;
                    break;
                default:
                    hookType = UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED;
                    break;
            }
            if ((type & hookType) != 0) {
                callback.hook(HypervisorBackend.this, address, size, value, user, unmappedType);
            }
        }
    }

    protected EventMemHookNotifier eventMemHookNotifier;

    @Override
    public void hook_add_new(EventMemHook callback, int type, Object userData) throws BackendException {
        if (eventMemHookNotifier != null) {
            throw new IllegalStateException();
        }
        eventMemHookNotifier = new EventMemHookNotifier(callback, type, userData);
    }

    protected InterruptHookNotifier interruptHookNotifier;

    @Override
    public void hook_add_new(InterruptHook callback, Object userData) throws BackendException {
        if (interruptHookNotifier != null) {
            throw new IllegalStateException();
        } else {
            interruptHookNotifier = new InterruptHookNotifier(callback, userData);
        }
    }

    protected final void notifyInterruptHook(int intno, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("notifyInterruptHook intno={}, swi={}", intno, swi);
        }
        if (interruptHookNotifier == null) {
            throw new IllegalStateException("interruptHookNotifier is null, bindInterruptHook not called before exception intno=" + intno + ", swi=" + swi);
        }
        interruptHookNotifier.notifyCallSVC(this, intno, swi);
    }

    protected final void callSVC(long pc, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("callSVC pc=0x{}, until=0x{}, swi={}", Long.toHexString(pc), Long.toHexString(until), swi);
        }
        if (pc == until) {
            emu_stop();
            return;
        }
        notifyInterruptHook(ARMEmulator.EXCP_SWI, swi);
    }

    @Override
    public void hook_add_new(BlockHook callback, long begin, long end, Object userData) throws BackendException {
        throw new UnsupportedOperationException();
    }

    protected static final int INS_SIZE = 4;

    protected long until;

    protected void onUntilChanged() {
    }

    @Override
    public final synchronized void emu_start(long begin, long until, long timeout, long count) throws BackendException {
        if (log.isDebugEnabled()) {
            log.debug("emu_start begin=0x{}, until=0x{}, timeout={}, count={}", Long.toHexString(begin), Long.toHexString(until), timeout, count);
        }
        this.until = until + INS_SIZE;
        onUntilChanged();
        try {
            hypervisor.emu_start(begin);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void emu_stop() throws BackendException {
        try {
            hypervisor.emu_stop();
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void destroy() throws BackendException {
        IOUtils.close(hypervisor);
    }

    @Override
    public int getPageSize() {
        return pageSize;
    }

    @Override
    public long getMemAllocatedSize() {
        return hypervisor.getMemAllocatedSize();
    }

    @Override
    public long getMemResidentSize() {
        return hypervisor.getMemResidentSize();
    }

    @Override
    public boolean isHypervisor() {
        return true;
    }
}
