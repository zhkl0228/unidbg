package com.github.unidbg.linux;

import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.android.AndroidApp;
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
        run("arm64-v8a");
        assertEquals("01new56789", FileUtils.readFileToString(file, StandardCharsets.UTF_8));

        FileUtils.writeStringToFile(file, "0123456789", StandardCharsets.UTF_8);
        run("armeabi-v7a");
        assertEquals("01new56789", FileUtils.readFileToString(file, StandardCharsets.UTF_8));
    }

    private void run(String abi) {
        try (AndroidApp app = NativeLibraryTest.builder("files", abi, new Unicorn2Factory(false)).setRootDir(folder.getRoot()).open()) {
            app.load();
            int fd = app.call("open", "/data/local/tmp/shared", IOConstants.O_RDWR).intValue();
            UnidbgPointer pointer = app.call("mmap", 0, app.getEmulator().getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE, MAP_SHARED, fd, 0).getPointer();
            pointer.setString(2, "new");
            pointer.setByte(5, (byte) '5');
        }
    }
}
