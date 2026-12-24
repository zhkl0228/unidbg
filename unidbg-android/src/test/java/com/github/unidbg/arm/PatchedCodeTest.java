package com.github.unidbg.arm;

import capstone.api.Instruction;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.binary.Hex;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

/**
 * Code changed after it ran: the change runs, and stays with a breakpoint on it.
 */
public class PatchedCodeTest {

    private interface Check {
        void run(AndroidEmulator emulator, Code code) throws Exception;
    }

    /**
     * A function that returns a constant, in ARM code for 32 bit: two instructions, of which the first is patched.
     */
    private static class Code {
        final AndroidEmulator emulator;
        final Backend backend;
        final long address;
        Code(AndroidEmulator emulator) {
            this.emulator = emulator;
            this.backend = emulator.getBackend();
            UnidbgPointer pointer = emulator.getMemory().mmap(emulator.getPageAlign(), UnicornConst.UC_PROT_ALL);
            this.address = pointer.peer;
            backend.mem_write(address, function(5));
        }
        /**
         * mov x0, #value; ret, or mov r0, #value; bx lr
         */
        byte[] function(int value) {
            return emulator.is64Bit() ? words(0xd2800000 | value << 5, 0xd65f03c0) : words(0xe3a00000 | value, 0xe12fff1e);
        }
        String mov(int value) {
            return (emulator.is64Bit() ? "mov x0, #" : "mov r0, #") + value;
        }
        void patch(int value) {
            write(address, function(value));
        }
        void write(long address, byte... bytes) {
            backend.mem_write(address, bytes);
            backend.removeJitCodeCache(address, address + bytes.length);
        }
        int call() {
            return Module.emulateFunction(emulator, address).intValue();
        }
        String read() {
            return Hex.encodeHexString(backend.mem_read(address, 8));
        }
    }

    private static byte[] words(int... words) {
        byte[] bytes = new byte[words.length * 4];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) (words[i / 4] >>> (i % 4 * 8));
        }
        return bytes;
    }

    private static void check(Check check) throws Exception {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                check.run(emulator, new Code(emulator));
            }
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for32Bit().addBackendFactory(factory).build()) {
                check.run(emulator, new Code(emulator));
            }
        }
    }

    @Test
    public void patched() throws Exception {
        check((emulator, code) -> {
            assertEquals(5, code.call());
            code.patch(7);
            assertEquals(7, code.call());
        });
    }

    /**
     * What is printed is the code as it is now, and as long as asked for.
     */
    @Test
    public void disassembled() throws Exception {
        check((emulator, code) -> {
            PrintStream out = new PrintStream(new ByteArrayOutputStream());
            assertEquals(2, emulator.printAssemble(out, code.address, 8, 0, null).length);
            Instruction[] insns = emulator.printAssemble(out, code.address, 4, 0, null);
            assertEquals(1, insns.length);
            assertSame(insns, emulator.printAssemble(out, code.address, 4, 0, null));
            code.patch(7);
            insns = emulator.printAssemble(out, code.address, 4, 0, null);
            assertArrayEquals(Arrays.copyOf(code.function(7), 4), insns[0].getBytes());
        });
    }

    @Test
    public void patchedAtBreakPoint() throws Exception {
        check((emulator, code) -> {
            assertEquals(5, code.call());
            int[] hits = new int[1];
            Debugger debugger = emulator.attach();
            debugger.addBreakPoint(code.address, (e, address) -> {
                if (hits[0]++ == 0) {
                    code.patch(7);
                    assertEquals(Hex.encodeHexString(code.function(7)), code.read());
                }
                return true;
            });
            assertEquals(7, code.call());
            assertEquals(7, code.call());
            assertEquals(2, hits[0]);
            assertEquals(Hex.encodeHexString(code.function(7)), code.read());
            debugger.removeBreakPoint(code.address);
            assertEquals(7, code.call());
            assertEquals(2, hits[0]);
        });
    }

    @Test
    public void patchedUnderBreakPoint() throws Exception {
        check((emulator, code) -> {
            assertEquals(5, code.call());
            int[] hits = new int[1];
            Debugger debugger = emulator.attach();
            for (int i = 0; i < 2; i++) { // Adding again replaces the breakpoint
                debugger.addBreakPoint(code.address, (e, address) -> {
                    hits[0]++;
                    return true;
                });
            }
            code.patch(7);
            assertEquals(Hex.encodeHexString(code.function(7)), code.read());
            assertEquals(7, code.call());
            assertEquals(1, hits[0]); // The patch leaves the breakpoint
            code.write(code.address + 1, code.function(9)[1]); // A part of the code under the breakpoint
            code.write(code.address, code.function(9)[0]);
            assertEquals(9, code.call());
            assertEquals(2, hits[0]);
            debugger.removeBreakPoint(code.address);
            assertEquals(Hex.encodeHexString(code.function(9)), code.read());
            assertEquals(9, code.call());
            assertEquals(2, hits[0]);
        });
    }

    @Test
    public void patchedFromConsole() throws Exception {
        check((emulator, code) -> {
            assertEquals(5, code.call());
            emulator.attach().addBreakPoint(code.address);
            String address = "0x" + Long.toHexString(code.address);
            int mov = emulator.is64Bit() ? 0xd2800000 | 9 << 5 : 0xe3a00000 | 9;
            assertEquals(7, callWithConsole(code, "p " + code.mov(7)));
            assertEquals(8, callWithConsole(code, "wx" + address + " " + Hex.encodeHexString(code.function(8))));
            assertEquals(9, callWithConsole(code, "wi" + address + " 0x" + Integer.toHexString(mov)));
            assertEquals(9, callWithConsole(code, "bt"));
        });
    }

    private static int callWithConsole(Code code, String command) {
        InputStream in = System.in;
        System.setIn(new ByteArrayInputStream((command + "\nc\n").getBytes(StandardCharsets.UTF_8)));
        try {
            return code.call();
        } finally {
            System.setIn(in);
        }
    }

}
