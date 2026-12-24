package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;

/**
 * The memory of a mapping with MAP_SHARED that is still there when the emulator is closed is in the file for the next one.
 */
public class SharedMappingTest {

    private static final int MAP_SHARED = 1;

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void closeEmulator() throws IOException {
        File file = new File(folder.getRoot(), "data/local/tmp/shared");
        FileUtils.writeStringToFile(file, "0123456789", StandardCharsets.UTF_8);
        run(AndroidEmulatorBuilder.for64Bit(), "arm64-v8a");
        assertEquals("01new56789", FileUtils.readFileToString(file, StandardCharsets.UTF_8));

        FileUtils.writeStringToFile(file, "0123456789", StandardCharsets.UTF_8);
        run(AndroidEmulatorBuilder.for32Bit(), "armeabi-v7a");
        assertEquals("01new56789", FileUtils.readFileToString(file, StandardCharsets.UTF_8));
    }

    private void run(AndroidEmulatorBuilder builder, String abi) throws IOException {
        try (AndroidEmulator emulator = builder.setRootDir(folder.getRoot()).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));
            memory.load(new File("src/test/native/android/libs/" + abi + "/libfiles.so"));
            Module libc = memory.findModule("libc.so");
            int fd = libc.callFunction(emulator, "open", "/data/local/tmp/shared", IOConstants.O_RDWR).intValue();
            Number address = libc.callFunction(emulator, "mmap", 0, emulator.getPageAlign(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE, MAP_SHARED, fd, 0);
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, address);
            pointer.setString(2, "new");
            pointer.setByte(5, (byte) '5');
        }
    }
}
