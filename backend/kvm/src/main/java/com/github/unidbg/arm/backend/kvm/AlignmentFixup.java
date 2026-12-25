package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.Stage1PageTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * Runs in place of the CPU an LDRD, STRD, LDM or STM of 32-bit code, of A32 or of Thumb, whose address is not word
 * aligned: the CPU takes an alignment fault on them, where unicorn runs them, as 32-bit Linux does by fixing them up in
 * arch/arm/mm/alignment.c. An exclusive, a VFP load or store, or an encoding the architecture leaves UNPREDICTABLE stays
 * the fault, as the exclusive does in Linux.
 * <p>
 * The words go one by one, as in unicorn and in Linux: a word EL0 may not access stops the run there, those before it
 * done, and is reported as unicorn reports it. Unicorn checks the page of the word's address first, then splits an access
 * across two pages: a load into the aligned words on either side, a store into its bytes.
 */
class AlignmentFixup {

    /**
     * How the backend reports an access EL0 may not make.
     */
    interface Faults {
        void notifyUnmapped(EventMemHook.UnmappedType type, long address, int size, long value);
        KvmException invalidAccess(EventMemHook.UnmappedType type, long address, int size, long pc);
        KvmException deniedAccess(EventMemHook.UnmappedType type, long address, long pc);
    }

    private static final Logger log = LoggerFactory.getLogger(AlignmentFixup.class);

    private static final long CPSR_T = 1 << 5;
    private static final long CPSR_IT = 3L << 25 | 0x3fL << 10; // IT[1:0] and IT[7:2]
    private static final long MASK = 0xffffffffL;

    /**
     * The words of an access, one after the other from address, each of a register: for an LDM or an STM those of its
     * list from the lowest, for an LDRD or an STRD its two. The base gets writeback after it, -1 for none.
     */
    private static class Access {
        final boolean load;
        final long address;
        final int[] registers;
        final int base;
        final long writeback;
        Access(boolean load, long address, int[] registers, int base, long writeback) {
            this.load = load;
            this.address = address & MASK;
            this.registers = registers;
            this.base = base;
            this.writeback = writeback & MASK;
        }
    }

    private final Kvm kvm;
    private final Stage1PageTables tables;
    private final Faults faults;

    AlignmentFixup(Kvm kvm, Stage1PageTables tables, Faults faults) {
        this.kvm = kvm;
        this.tables = tables;
        this.faults = faults;
    }

    /**
     * Runs the instruction at the pc of the trap, for an alignment fault: false leaves it to be the fault.
     */
    boolean run() {
        long pc = kvm.reg_read_pc64();
        long cpsr = kvm.reg_read_nzcv();
        boolean thumb = (cpsr & CPSR_T) != 0;
        int size;
        int insn;
        Access access;
        if (thumb) {
            int hw1 = halfword(pc);
            if (hw1 >= 0xe800) {
                int hw2 = halfword(pc + 2);
                size = 4;
                insn = hw1 << 16 | hw2;
                access = decodeThumb32(hw1, hw2);
            } else {
                size = 2;
                insn = hw1;
                access = decodeThumb16(hw1);
            }
        } else {
            size = 4;
            insn = word(pc);
            access = decodeA32(insn);
        }
        if (access == null) {
            return false;
        }
        int count = access.registers.length;
        long next = pc + size;
        if (access.load) {
            long[] values = new long[count];
            for (int i = 0; i < count; i++) {
                long address = (access.address + 4L * i) & MASK;
                long blocked = blocked(address, false);
                if (blocked >= 0) {
                    for (int j = 0; j < i; j++) {
                        kvm.reg_write64(access.registers[j], values[j]);
                    }
                    if (tables.isMapped(blocked)) {
                        throw faults.deniedAccess(EventMemHook.UnmappedType.Read, blocked, pc);
                    }
                    faults.notifyUnmapped(EventMemHook.UnmappedType.Read, blocked, 4, 0);
                    throw faults.invalidAccess(EventMemHook.UnmappedType.Read, blocked, 4, pc);
                }
                values[i] = word(address) & MASK;
            }
            if (access.registers[count - 1] == 15) { // LoadWritePC, interworking, from the last word
                long value = values[count - 1];
                if ((value & 1) != 0) {
                    cpsr |= CPSR_T;
                    next = value & ~1L;
                } else if ((value & 2) == 0) {
                    cpsr &= ~CPSR_T;
                    next = value;
                } else { // UNPREDICTABLE
                    return false;
                }
            }
            for (int i = 0; i < count; i++) {
                int register = access.registers[i];
                if (register != 15) {
                    kvm.reg_write64(register, values[i]);
                }
            }
        } else {
            for (int i = 0; i < count; i++) {
                long address = (access.address + 4L * i) & MASK;
                int register = access.registers[i];
                long value = register == 15 ? pc + 8 : kvm.reg_read64(register) & MASK; // A32 alone stores the pc
                byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) value).array();
                long blocked = blocked(address, true);
                if (blocked < 0) {
                    kvm.mem_write(address, bytes);
                    continue;
                }
                if (blocked == address) {
                    if (tables.isMapped(address)) {
                        throw faults.deniedAccess(EventMemHook.UnmappedType.Write, address, pc);
                    }
                    faults.notifyUnmapped(EventMemHook.UnmappedType.Write, address, 4, value);
                    throw faults.invalidAccess(EventMemHook.UnmappedType.Write, address, 4, pc);
                }
                int before = (int) (blocked - address); // the bytes in the page of the address, which go in
                kvm.mem_write(address, Arrays.copyOf(bytes, before));
                if (tables.isMapped(blocked)) {
                    throw faults.deniedAccess(EventMemHook.UnmappedType.Write, blocked, pc);
                }
                for (int j = before; j < 4; j++) {
                    faults.notifyUnmapped(EventMemHook.UnmappedType.Write, blocked + j - before, 1, bytes[j] & 0xff);
                }
                throw faults.invalidAccess(EventMemHook.UnmappedType.Write, blocked, 1, pc);
            }
        }
        if (access.base >= 0) {
            kvm.reg_write64(access.base, access.writeback);
        }
        if (thumb) {
            cpsr = itAdvance(cpsr);
        }
        kvm.reg_set_nzcv(cpsr);
        kvm.reg_set_pc64(next & MASK);
        if (log.isDebugEnabled()) {
            log.debug("Fixed up an unaligned access: pc=0x{}, insn=0x{}, address=0x{}, thumb={}", Long.toHexString(pc), Integer.toHexString(insn), Long.toHexString(access.address), thumb);
        }
        return true;
    }

    /**
     * Where unicorn finds the word at address it may not access, -1 for none: at the address for its page, or else at the
     * start of the next page, which the word goes into.
     */
    private long blocked(long address, boolean write) {
        if (tables.denies(address, write)) {
            return address;
        }
        long last = address + 3;
        if (tables.denies(last, write)) {
            return last & -Stage1PageTables.GRANULE;
        }
        return -1;
    }

    private long register(int n) {
        return kvm.reg_read64(n) & MASK;
    }

    private int halfword(long address) {
        return ByteBuffer.wrap(kvm.mem_read(address, 2)).order(ByteOrder.LITTLE_ENDIAN).getShort() & 0xffff;
    }

    private int word(long address) {
        return ByteBuffer.wrap(kvm.mem_read(address, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static int[] list(int registers) {
        int[] list = new int[Integer.bitCount(registers)];
        int i = 0;
        for (int n = 0; n < 16; n++) {
            if ((registers & (1 << n)) != 0) {
                list[i++] = n;
            }
        }
        return list;
    }

    /**
     * ITAdvance: the IT block goes on to its next instruction, or ends with the last.
     */
    private static long itAdvance(long cpsr) {
        int it = (int) ((cpsr >>> 25) & 3 | (cpsr >>> 8) & 0xfc);
        if ((it & 7) == 0) {
            it = 0;
        } else {
            it = it & 0xe0 | (it << 1) & 0x1f;
        }
        return cpsr & ~CPSR_IT | (long) (it & 3) << 25 | (long) (it & 0xfc) << 8;
    }

    private Access decodeA32(int insn) {
        if ((insn >>> 28) == 0xf) { // the unconditional instructions
            return null;
        }
        int n = (insn >> 16) & 0xf;
        boolean p = (insn & 0x01000000) != 0;
        boolean u = (insn & 0x00800000) != 0;
        boolean w = (insn & 0x00200000) != 0;
        if ((insn & 0x0e1000d0) == 0x000000d0) { // LDRD and STRD, immediate and register
            boolean load = (insn & 0x20) == 0;
            int t = (insn >> 12) & 0xf;
            boolean wback = !p || w;
            if (!p && w || (t & 1) != 0 || t == 14 || n == 15 || wback && (n == t || n == t + 1)) {
                return null;
            }
            long offset;
            if ((insn & 0x00400000) != 0) {
                offset = (insn >> 4) & 0xf0 | insn & 0xf;
            } else {
                int m = insn & 0xf;
                if (m == 15 || load && (m == t || m == t + 1)) {
                    return null;
                }
                offset = register(m);
            }
            long rn = register(n);
            long offsetAddress = u ? rn + offset : rn - offset;
            return new Access(load, p ? offsetAddress : rn, new int[]{t, t + 1}, wback ? n : -1, offsetAddress);
        }
        if ((insn & 0x0e000000) == 0x08000000) { // LDM and STM
            boolean load = (insn & 0x00100000) != 0;
            int registers = insn & 0xffff;
            // S: the user registers, or a return from an exception, neither of which EL0 has
            if ((insn & 0x00400000) != 0 || n == 15 || registers == 0 || w && load && (registers & (1 << n)) != 0) {
                return null;
            }
            int count = Integer.bitCount(registers);
            long rn = register(n);
            long start = u ? (p ? rn + 4 : rn) : (p ? rn - 4L * count : rn - 4L * count + 4);
            return new Access(load, start, list(registers), w ? n : -1, u ? rn + 4L * count : rn - 4L * count);
        }
        return null;
    }

    private Access decodeThumb32(int hw1, int hw2) {
        int n = hw1 & 0xf;
        boolean load = (hw1 & 0x10) != 0;
        boolean w = (hw1 & 0x20) != 0;
        if ((hw1 & 0xfe40) == 0xe840 && (hw1 & 0x0120) != 0) { // LDRD and STRD, immediate
            boolean p = (hw1 & 0x100) != 0;
            boolean u = (hw1 & 0x80) != 0;
            int t = hw2 >>> 12;
            int t2 = (hw2 >> 8) & 0xf;
            // Rn of 15: LDRD of a literal, of an address that is word aligned
            if (n == 15 || w && (n == t || n == t2) || t == 13 || t == 15 || t2 == 13 || t2 == 15 || load && t == t2) {
                return null;
            }
            long offset = (hw2 & 0xff) << 2;
            long rn = register(n);
            long offsetAddress = u ? rn + offset : rn - offset;
            return new Access(load, p ? offsetAddress : rn, new int[]{t, t2}, w ? n : -1, offsetAddress);
        }
        if ((hw1 & 0xffc0) == 0xe880 || (hw1 & 0xffc0) == 0xe900) { // LDM, LDMDB, STM and STMDB
            boolean increment = (hw1 & 0xffc0) == 0xe880;
            int count = Integer.bitCount(hw2);
            if (n == 15 || count < 2 || (hw2 & 0x2000) != 0 || (load ? (hw2 & 0xc000) == 0xc000 : (hw2 & 0x8000) != 0) || w && (hw2 & (1 << n)) != 0) {
                return null;
            }
            long rn = register(n);
            long start = increment ? rn : rn - 4L * count;
            return new Access(load, start, list(hw2), w ? n : -1, increment ? rn + 4L * count : rn - 4L * count);
        }
        return null;
    }

    private Access decodeThumb16(int hw) {
        if ((hw & 0xf000) == 0xc000) { // LDM and STM, STM always with writeback, LDM unless it loads the base
            boolean load = (hw & 0x800) != 0;
            int n = (hw >> 8) & 7;
            int registers = hw & 0xff;
            if (registers == 0) {
                return null;
            }
            long rn = register(n);
            boolean wback = !load || (registers & (1 << n)) == 0;
            return new Access(load, rn, list(registers), wback ? n : -1, rn + 4L * Integer.bitCount(registers));
        }
        if ((hw & 0xfe00) == 0xb400) { // PUSH, of LR with M
            int registers = hw & 0xff | (hw & 0x100) << 6;
            if (registers == 0) {
                return null;
            }
            long start = register(13) - 4L * Integer.bitCount(registers);
            return new Access(false, start, list(registers), 13, start);
        }
        if ((hw & 0xfe00) == 0xbc00) { // POP, of the PC with P
            int registers = hw & 0xff | (hw & 0x100) << 7;
            if (registers == 0) {
                return null;
            }
            long sp = register(13);
            return new Access(true, sp, list(registers), 13, sp + 4L * Integer.bitCount(registers));
        }
        return null;
    }

}
