package com.github.unidbg.linux.syscall;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * A program of the classic BPF, as far as a filter of system calls can have it. It computes a number from the struct
 * seccomp_data of a call.
 */
final class FilterProgram {

    static final int INSTRUCTION_SIZE = 8; // struct sock_filter
    static final int MAX_LENGTH = 4096;
    /** That of a struct seccomp_data: the number of the call, the architecture, the program counter and six arguments. */
    static final int DATA_SIZE = 64;

    private static final int WORDS = 16; // that a program has to keep something

    // The classes of instructions
    private static final int LD = 0, LDX = 1, ST = 2, STX = 3, ALU = 4, JMP = 5, RET = 6, MISC = 7;
    // The operand of ALU and JMP: the constant or X
    private static final int X = 8;
    // The modes of LD and LDX
    private static final int IMM = 0, ABS = 0x20, MEM = 0x60, LEN = 0x80;
    // The operations of ALU
    private static final int ADD = 0, SUB = 0x10, MUL = 0x20, DIV = 0x30, OR = 0x40, AND = 0x50, LSH = 0x60, RSH = 0x70, NEG = 0x80, XOR = 0xa0;
    // Those of JMP
    private static final int JA = 0, JEQ = 0x10, JGT = 0x20, JGE = 0x30, JSET = 0x40;
    private static final int RET_A = RET | 0x10;
    private static final int TAX = MISC, TXA = MISC | 0x80;

    private final int[] codes;
    private final int[] jumps; // when the condition is true, and in the second byte when it is not
    private final int[] constants;

    private FilterProgram(int length) {
        codes = new int[length];
        jumps = new int[length];
        constants = new int[length];
    }

    int getLength() {
        return codes.length;
    }

    /**
     * @param data an array of struct sock_filter
     * @return null for a program that the kernel does not take
     */
    static FilterProgram create(byte[] data) {
        FilterProgram program = new FilterProgram(data.length / INSTRUCTION_SIZE);
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < program.codes.length; i++) {
            program.codes[i] = buffer.getShort() & 0xffff;
            program.jumps[i] = buffer.getShort() & 0xffff;
            program.constants[i] = buffer.getInt();
        }
        return program.isValid() ? program : null;
    }

    /**
     * @return one that gives the same for each system call
     */
    static FilterProgram createReturn(int value) {
        FilterProgram program = new FilterProgram(1);
        program.codes[0] = RET;
        program.constants[0] = value;
        return program;
    }

    private boolean isValid() {
        int length = codes.length;
        int code = codes[length - 1];
        if (code != RET && code != RET_A) {
            return false;
        }
        // Which words have something on every way to an instruction: those that lead to it are all before it
        int[] kept = new int[length];
        Arrays.fill(kept, -1);
        kept[0] = 0;
        for (int i = 0; i < length; i++) {
            if (!isValid(i, kept[i])) {
                return false;
            }
            int after = kept[i];
            if (codes[i] == ST || codes[i] == STX) {
                after |= 1 << constants[i];
            }
            if ((codes[i] & 7) == JMP) {
                for (int target : getTargets(i)) {
                    kept[target] &= after;
                }
            } else if (i + 1 < length) { // also behind a return, as in the kernel
                kept[i + 1] &= after;
            }
        }
        return true;
    }

    /**
     * @return where a jump leads to
     */
    private int[] getTargets(int index) {
        if (codes[index] == (JMP | JA)) {
            return new int[]{index + 1 + constants[index]};
        }
        return new int[]{index + 1 + (jumps[index] & 0xff), index + 1 + (jumps[index] >> 8)};
    }

    /**
     * @param kept the words that have something, a bit for each
     */
    private boolean isValid(int index, int kept) {
        int constant = constants[index];
        switch (codes[index]) {
            case LD | ABS:
                return constant >= 0 && constant < DATA_SIZE && (constant & 3) == 0;
            case LD | MEM:
            case LDX | MEM:
                return constant >= 0 && constant < WORDS && (kept & 1 << constant) != 0;
            case ST:
            case STX:
                return constant >= 0 && constant < WORDS;
            case ALU | DIV:
                return constant != 0;
            case ALU | LSH:
            case ALU | RSH:
                return constant >= 0 && constant < Integer.SIZE;
            case JMP | JA:
                return constant >= 0 && constant < codes.length - index - 1;
            case JMP | JEQ:
            case JMP | JEQ | X:
            case JMP | JGT:
            case JMP | JGT | X:
            case JMP | JGE:
            case JMP | JGE | X:
            case JMP | JSET:
            case JMP | JSET | X:
                return Math.max(jumps[index] & 0xff, jumps[index] >> 8) < codes.length - index - 1;
            case LD | IMM:
            case LD | LEN:
            case LDX | IMM:
            case LDX | LEN:
            case ALU | ADD:
            case ALU | ADD | X:
            case ALU | SUB:
            case ALU | SUB | X:
            case ALU | MUL:
            case ALU | MUL | X:
            case ALU | DIV | X:
            case ALU | AND:
            case ALU | AND | X:
            case ALU | OR:
            case ALU | OR | X:
            case ALU | XOR:
            case ALU | XOR | X:
            case ALU | LSH | X:
            case ALU | RSH | X:
            case ALU | NEG:
            case RET:
            case RET_A:
            case TAX:
            case TXA:
                return true;
            default:
                return false;
        }
    }

    /**
     * @param data a struct seccomp_data
     */
    int run(ByteBuffer data) {
        int[] words = new int[WORDS];
        int a = 0, x = 0;
        for (int i = 0; ; i++) {
            int code = codes[i], constant = constants[i];
            int operand = (code & X) == 0 ? constant : x;
            switch (code & 7) {
                case LD:
                    a = load(code, constant, words, data);
                    break;
                case LDX:
                    x = load(code, constant, words, data);
                    break;
                case ST:
                    words[constant] = a;
                    break;
                case STX:
                    words[constant] = x;
                    break;
                case ALU:
                    if ((code & 0xf0) == DIV && operand == 0) {
                        return 0; // which ends the program
                    }
                    a = compute(code & 0xf0, a, operand);
                    break;
                case JMP:
                    i += (code & 0xf0) == JA ? constant : isTrue(code & 0xf0, a, operand) ? jumps[i] & 0xff : jumps[i] >> 8;
                    break;
                case RET:
                    return code == RET ? constant : a;
                default: // MISC
                    if (code == TAX) {
                        x = a;
                    } else {
                        a = x;
                    }
            }
        }
    }

    private static int load(int code, int constant, int[] words, ByteBuffer data) {
        switch (code & 0xe0) {
            case IMM:
                return constant;
            case ABS:
                return data.getInt(constant);
            case MEM:
                return words[constant];
            default: // LEN
                return DATA_SIZE;
        }
    }

    private static int compute(int operation, int a, int operand) {
        switch (operation) {
            case ADD:
                return a + operand;
            case SUB:
                return a - operand;
            case MUL:
                return a * operand;
            case DIV:
                return Integer.divideUnsigned(a, operand);
            case OR:
                return a | operand;
            case AND:
                return a & operand;
            case LSH:
                return a << operand;
            case RSH:
                return a >>> operand;
            case NEG:
                return -a;
            default: // XOR
                return a ^ operand;
        }
    }

    private static boolean isTrue(int condition, int a, int operand) {
        switch (condition) {
            case JEQ:
                return a == operand;
            case JGT:
                return Integer.compareUnsigned(a, operand) > 0;
            case JGE:
                return Integer.compareUnsigned(a, operand) >= 0;
            default: // JSET
                return (a & operand) != 0;
        }
    }

}
