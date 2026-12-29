package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import net.fornwall.jelf.ElfFile;
import net.fornwall.jelf.ElfSection;
import net.fornwall.jelf.ElfSegment;
import net.fornwall.jelf.ElfSymbol;
import org.apache.commons.io.IOUtils;
import org.tukaani.xz.XZInputStream;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Has the garbage collector call <code>Thread::RunFlipFunction</code>, which the compiler has put into its callers in this runtime.
 * <p>
 * In place of a method Frida has a copy of its structure. It hooks that function to tell the copy where the class of the method is when
 * the collector moves classes. Without it the collector fails once it finds a copy on the stack of a thread.
 */
final class FlipFunction {

    private static final String FUNCTION = "_ZN3art6Thread15RunFlipFunctionEPS0_";
    private static final String VISITOR = "_ZN3art2gc9collector11MarkCompact17ThreadFlipVisitor3RunEPNS_6ThreadE"; // what the collector runs for each thread, its argument

    private static final int B = 0x14000000, BL = 0x94000000, RET = 0xd65f03c0, NOP = 0xd503201f;
    private static final int HOOK_INSTRUCTIONS = 4; // that a jump of Frida takes at most

    private final LibraryFile file;
    private final ElfFile elf;

    private FlipFunction(LibraryFile file) throws IOException {
        this.file = file;
        this.elf = ElfFile.fromBuffer(file.mapBuffer());
    }

    /**
     * @param library the runtime, whose code nobody has hooked yet
     */
    static void restore(AndroidEmulator emulator, Module library, LibraryFile file) {
        try {
            new FlipFunction(file).restore(emulator, library);
        } catch (IOException e) {
            throw new UncheckedIOException("Read " + file.getPath(), e);
        }
    }

    private void restore(AndroidEmulator emulator, Module library) throws IOException {
        long function = library.findSymbolByName(FUNCTION, false).getAddress();
        if (!isCalled(function - library.base)) {
            ElfSymbol visitor = readSymbols().getSymbolTableSection().getELFSymbolByName(VISITOR);
            replace(emulator, function, library.base + visitor.value);
        }
    }

    /**
     * @return a file with the names of the functions that no other library may call
     */
    private ElfFile readSymbols() throws IOException {
        for (int i = 1; ; i++) {
            ElfSection section = elf.getSection(i);
            if (section.getName().equals(".gnu_debugdata")) {
                byte[] data = new byte[(int) section.size];
                ByteBuffer buffer = file.mapBuffer();
                buffer.position((int) section.section_offset);
                buffer.get(data);
                return ElfFile.fromBuffer(ByteBuffer.wrap(IOUtils.toByteArray(new XZInputStream(new ByteArrayInputStream(data)))));
            }
        }
    }

    private boolean isCalled(long function) throws IOException {
        ByteBuffer code = file.mapBuffer().order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < elf.num_ph; i++) {
            ElfSegment segment = elf.getProgramHeader(i);
            if (segment.type == ElfSegment.PT_LOAD && (segment.flags & ElfSegment.PF_X) != 0) {
                for (long offset = 0; offset < segment.file_size; offset += 4) {
                    int instruction = code.getInt((int) (segment.offset + offset));
                    long address = segment.virtual_address + offset;
                    if (instruction == branch(B, address, function) || instruction == branch(BL, address, function)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static int branch(int opcode, long from, long to) {
        return opcode | (int) (to - from >> 2) & 0x3ffffff;
    }

    /**
     * Makes a function that does nothing of the one that nothing calls, and puts a call of it behind that, which the visitor begins with.
     */
    private static void replace(AndroidEmulator emulator, long function, long visitor) {
        UnidbgPointer entry = Objects.requireNonNull(UnidbgPointer.pointer(emulator, visitor));
        int first = entry.getInt(0);
        if ((first & 0xff8003ff) != 0xd10003ff) { // sub sp, sp, #size, which does the same elsewhere
            throw new IllegalStateException("Unknown first instruction of " + VISITOR + ": 0x" + Integer.toHexString(first));
        }
        int[] empty = new int[HOOK_INSTRUCTIONS + 1];
        Arrays.fill(empty, NOP);
        empty[HOOK_INSTRUCTIONS] = RET;
        long call = function + empty.length * 4L;
        int[] code = {
                0xa9be07e0, // stp x0, x1, [sp, #-0x20]!
                0xf9000bfe, // str x30, [sp, #0x10]
                0xaa0103e0, // mov x0, x1
                branch(BL, call + 3 * 4, function),
                0xf9400bfe, // ldr x30, [sp, #0x10]
                0xa8c207e0, // ldp x0, x1, [sp], #0x20
                first,
                branch(B, call + 7 * 4, visitor + 4),
        };
        write(emulator, function, empty);
        write(emulator, call, code);
        write(emulator, visitor, branch(B, visitor, call));
    }

    private static void write(AndroidEmulator emulator, long address, int... code) {
        Objects.requireNonNull(UnidbgPointer.pointer(emulator, address)).write(0, code, 0, code.length);
        emulator.getBackend().removeJitCodeCache(address, address + code.length * 4L);
    }

}
