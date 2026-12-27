package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO.DirectoryEntry;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.sun.jna.Platform;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assume.assumeFalse;

/**
 * The types of files. The functions are in src/test/native/file_types.m.
 */
public class FileTypesTest extends AbstractNativeTest {

    static final String PROCESS_NAME = "/types.app/types";

    public FileTypesTest() {
        super("libfile_types.dylib");
        systemVersion = "17.4";
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).setProcessName(PROCESS_NAME).build();
    }

    @Test
    public void types() throws IOException {
        check("type_functions", "dynamic_types", "type_objects");
    }

    @Test
    public void files() throws IOException {
        assumeFalse("A name cannot have a colon there", Platform.isWindows());
        check("types_of_files", "newer_values");
    }

    @Test
    public void modes() throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        check("types_by_mode");
    }

    /** An app has its types in the Info.plist. */
    @Test
    public void ownTypes() throws IOException {
        files = FileTypesTest::resolve;
        check("own_types");
    }

    static FileResult<DarwinFileIO> resolve(Emulator<DarwinFileIO> emulator, String path, int oflags) {
        switch (path) {
            case "/types.app":
                return FileResult.success(new DirectoryFileIO(oflags, path, new DirectoryEntry(true, "Info.plist")));
            case "/types.app/Info.plist":
                return FileResult.success(new SimpleFileIO(oflags, new File("src/test/native/file_types.plist"), path));
            default:
                return null;
        }
    }

}
