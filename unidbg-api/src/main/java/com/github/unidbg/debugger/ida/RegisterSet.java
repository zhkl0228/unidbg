package com.github.unidbg.debugger.ida;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The registers the Linux ARM server of IDA describes (arm_regs.cpp), in its order, and how unidbg reads and writes
 * them.
 */
final class RegisterSet {

    private static final int REGISTER_IP = 0x2;
    private static final int REGISTER_SP = 0x4;
    private static final int REGISTER_FP = 0x8;
    private static final int REGISTER_ADDRESS = 0x10;
    private static final int REGISTER_CUSTFMT = 0x100;

    private static final int ARM_RC_GENERAL = 1;
    private static final int ARM_RC_VFP = 2;
    private static final int ARM_RC_NEON = 4;

    private static final int DT_DWORD = 2;
    private static final int DT_QWORD = 7;
    private static final int DT_BYTE16 = 8;

    private static final List<String> CLASSES = Arrays.asList("General registers", "VFP registers", "NEON registers");

    private static final String[] ARM32_PSR = {
            "MODE", "MODE", "MODE", "MODE", "MODE", "T", "F", "I", "A", "E", "IT", "IT", "IT", "IT", "IT", "IT",
            "GE", "GE", "GE", "GE", null, null, null, null, "J", "IT2", "IT2", "Q", "V", "C", "Z", "N"
    };
    private static final String[] ARM64_PSR = {
            "M", "M", "M", "M", "M", "T", "F", "I", "A", "E", "IT", "IT", "IT", "IT", "IT", "IT",
            "GE", "GE", "GE", "GE", "IL", null, null, null, null, "IT2", "IT2", "Q", "V", "C", "Z", "N"
    };
    /**
     * A register of a custom format sends only the first name of its formats.
     */
    private static final String[] NEON_FORMATS = {"NEON_16_bytes"};
    private static final String[] VFP_FORMAT = {"VFP_1_double"};

    /**
     * How unidbg holds a register.
     */
    private enum Kind {
        /**
         * An integer register: the id of unicorn.
         */
        INT,
        /**
         * A SIMD or FP register, read as a vector: the id of unicorn, and the bytes of it the client sees.
         */
        VECTOR,
        /**
         * A register unidbg does not hold.
         */
        NONE
    }

    static final class Register {
        final String name;
        final int flags;
        final int registerClass;
        final int dtype;
        final String[] bitStrings;
        final long defaultBitStringsMask;
        private final Kind kind;
        private final int regId;
        private final int size;

        private Register(String name, int flags, int registerClass, int dtype, String[] bitStrings, long defaultBitStringsMask,
                         Kind kind, int regId, int size) {
            this.name = name;
            this.flags = flags;
            this.registerClass = registerClass;
            this.dtype = dtype;
            this.bitStrings = bitStrings;
            this.defaultBitStringsMask = defaultBitStringsMask;
            this.kind = kind;
            this.regId = regId;
            this.size = size;
        }
    }

    private final Emulator<?> emulator;
    final List<Register> registers;
    private final byte[] serialized;

    RegisterSet(Emulator<?> emulator) {
        this.emulator = emulator;
        this.registers = Collections.unmodifiableList(emulator.is32Bit() ? arm32() : arm64());
        this.serialized = serialize();
    }

    private static Register integer(String name, int flags, int dtype, int regId) {
        return new Register(name, flags, ARM_RC_GENERAL, dtype, null, 0, Kind.INT, regId, 0);
    }

    private static List<Register> arm64() {
        List<Register> list = new ArrayList<>(68);
        for (int i = 0; i <= 28; i++) {
            list.add(integer("X" + i, REGISTER_ADDRESS, DT_QWORD, Arm64Const.UC_ARM64_REG_X0 + i));
        }
        list.add(integer("X29", REGISTER_ADDRESS | REGISTER_FP, DT_QWORD, Arm64Const.UC_ARM64_REG_X29));
        list.add(integer("X30", REGISTER_ADDRESS, DT_QWORD, Arm64Const.UC_ARM64_REG_X30));
        list.add(integer("SP", REGISTER_ADDRESS | REGISTER_SP, DT_QWORD, Arm64Const.UC_ARM64_REG_SP));
        list.add(integer("PC", REGISTER_ADDRESS | REGISTER_IP, DT_QWORD, Arm64Const.UC_ARM64_REG_PC));
        list.add(new Register("PSR", 0, ARM_RC_GENERAL, DT_DWORD, ARM64_PSR, 0xF8000000L, Kind.INT, Arm64Const.UC_ARM64_REG_NZCV, 0));
        for (int i = 0; i < 32; i++) {
            list.add(new Register("V" + i, REGISTER_CUSTFMT, ARM_RC_NEON, DT_BYTE16, NEON_FORMATS, 0, Kind.VECTOR, Arm64Const.UC_ARM64_REG_Q0 + i, 16));
        }
        // unidbg has no id for these two
        list.add(new Register("FPSR", 0, ARM_RC_NEON, DT_DWORD, null, 0, Kind.NONE, 0, 0));
        list.add(new Register("FPCR", 0, ARM_RC_NEON, DT_DWORD, null, 0, Kind.NONE, 0, 0));
        return list;
    }

    private static List<Register> arm32() {
        List<Register> list = new ArrayList<>(50);
        for (int i = 0; i <= 11; i++) {
            list.add(integer("R" + i, REGISTER_ADDRESS, DT_DWORD, ArmConst.UC_ARM_REG_R0 + i));
        }
        list.add(integer("R12", REGISTER_ADDRESS | REGISTER_FP, DT_DWORD, ArmConst.UC_ARM_REG_R12));
        list.add(integer("SP", REGISTER_ADDRESS | REGISTER_SP, DT_DWORD, ArmConst.UC_ARM_REG_SP));
        list.add(integer("LR", REGISTER_ADDRESS, DT_DWORD, ArmConst.UC_ARM_REG_LR));
        list.add(integer("PC", REGISTER_ADDRESS | REGISTER_IP, DT_DWORD, ArmConst.UC_ARM_REG_PC));
        list.add(new Register("PSR", 0, ARM_RC_GENERAL, DT_DWORD, ARM32_PSR, 0xF800007FL, Kind.INT, ArmConst.UC_ARM_REG_CPSR, 0));
        for (int i = 0; i < 32; i++) {
            // The backends read D0 to D15 only
            Kind kind = i < 16 ? Kind.VECTOR : Kind.NONE;
            list.add(new Register("D" + i, REGISTER_CUSTFMT, ARM_RC_VFP, DT_QWORD, VFP_FORMAT, 0, kind, ArmConst.UC_ARM_REG_D0 + i, 8));
        }
        list.add(new Register("FPSCR", 0, ARM_RC_VFP, DT_DWORD, null, 0, Kind.INT, ArmConst.UC_ARM_REG_FPSCR, 0));
        return list;
    }

    /**
     * The set as serialize_dynamic_register_set packs it: a marker, the classes, the bit names of every register
     * that has them, then the registers and the default classes.
     */
    private byte[] serialize() {
        PacketWriter writer = new PacketWriter();
        writer.dd(0xffffff01L);
        writer.dd(CLASSES.size());
        for (String name : CLASSES) {
            writer.str(name);
        }
        List<Register> withBits = new ArrayList<>();
        for (Register register : registers) {
            if (register.bitStrings != null) {
                withBits.add(register);
            }
        }
        writer.dd(withBits.size());
        for (Register register : withBits) {
            writer.dd(register.bitStrings.length);
            for (String bit : register.bitStrings) {
                writer.str(bit == null ? "" : bit);
            }
        }
        writer.dd(registers.size());
        for (Register register : registers) {
            writer.str(register.name).dd(register.flags).dd(register.registerClass).dd(register.dtype);
            writer.dd(register.bitStrings == null ? 0 : withBits.indexOf(register) + 1);
            writer.dq(register.defaultBitStringsMask + 1);
        }
        writer.dd(ARM_RC_GENERAL);
        return writer.toByteArray();
    }

    byte[] serialized() {
        return serialized.clone();
    }

    /**
     * Packs the value of the register as append_regval does: an integer, the bytes of a vector, or unavailable.
     */
    void appendValue(PacketWriter writer, Register register) {
        Backend backend = emulator.getBackend();
        switch (register.kind) {
            case INT: {
                long value = backend.reg_read(register.regId).longValue();
                if (register.dtype == DT_DWORD) {
                    value &= 0xffffffffL;
                }
                writer.dd(1).dq(value + 1); // RVT_INT
                break;
            }
            case VECTOR: {
                byte[] vector = backend.reg_read_vector(register.regId);
                if (vector == null) { // Not read by this backend
                    writer.dd(0); // RVT_UNAVAILABLE
                } else {
                    writer.dd(3).dd(register.size).bytes(Arrays.copyOf(vector, register.size)); // custom data
                }
                break;
            }
            case NONE:
                writer.dd(0); // RVT_UNAVAILABLE
                break;
            default:
                throw new IllegalStateException("Unknown kind " + register.kind);
        }
    }

    /**
     * Writes an integer to the register; returns whether unidbg holds it as one.
     */
    boolean writeInteger(Register register, long value) {
        if (register.kind != Kind.INT) {
            return false;
        }
        Backend backend = emulator.getBackend();
        if (emulator.is32Bit()) {
            if (register.regId == ArmConst.UC_ARM_REG_PC && ARM.isThumb(backend)) {
                value |= 1; // The client writes the address; unicorn takes the instruction set from its low bit
            }
            backend.reg_write(register.regId, (int) value);
        } else {
            backend.reg_write(register.regId, value);
        }
        return true;
    }

}
