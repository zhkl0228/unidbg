package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import static org.junit.Assert.assertEquals;

/**
 * Libraries whose segments share a page, or overlap as those of packers do. The source is
 * src/test/native/android/segments.c: its data follows the code in the same page and ends in the next one.
 */
public class OverlappingSegmentsTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void segments64() throws IOException {
        check(true, "arm64-v8a");
    }

    @Test
    public void segments32() throws IOException {
        check(false, "armeabi-v7a");
    }

    private void check(boolean is64Bit, String abi) throws IOException {
        byte[] library = FileUtils.readFileToByteArray(new File("src/test/native/android/libs/" + abi + "/libsegments.so"));
        ByteBuffer elf = ByteBuffer.wrap(library).order(ByteOrder.LITTLE_ENDIAN);
        int text = is64Bit ? (int) elf.getLong(32) : elf.getInt(28); // the first program header
        int fileSize = text + (is64Bit ? 32 : 16);
        int textSize = elf.getInt(fileSize);

        checkLibrary(is64Bit, library);
        setSize(elf, is64Bit, fileSize, textSize + 0x100); // ends inside the data
        checkLibrary(is64Bit, library);
        setSize(elf, is64Bit, fileSize, library.length); // the whole file, with what follows the data
        checkLibrary(is64Bit, library);
    }

    /** Both p_filesz and p_memsz. */
    private static void setSize(ByteBuffer elf, boolean is64Bit, int offset, int size) {
        elf.putInt(offset, size);
        elf.putInt(offset + (is64Bit ? 8 : 4), size);
    }

    private void checkLibrary(boolean is64Bit, byte[] library) throws IOException {
        File file = folder.newFile();
        FileUtils.writeByteArrayToFile(file, library);
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build()) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
            Module module = emulator.getMemory().load(file);
            assertEquals(12340, module.callFunction(emulator, "check_segments").intValue());
        }
    }

}
