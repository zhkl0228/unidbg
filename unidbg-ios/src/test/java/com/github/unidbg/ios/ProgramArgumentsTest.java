package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FilenameUtils;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;

/**
 * What the initializers of an image and the main function of a program are given. The functions are in src/test/native/arguments.m.
 */
public class ProgramArgumentsTest extends AbstractNativeTest {

    private static final File BINARIES = new File("src/test/resources/example_binaries");

    private String processName = "/private/var/程序/arguments";

    public ProgramArgumentsTest() {
        super("libarguments_offsets.dylib");
        libraryResolver = new DarwinResolver() {
            @Override
            public LibraryFile resolveLibrary(Emulator<?> emulator, String libraryName) {
                File file = new File(BINARIES, FilenameUtils.getName(libraryName));
                return file.exists() ? new MachOLibraryFile(file) : super.resolveLibrary(emulator, libraryName);
            }
        };
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addEnv("ARGUMENTS_TEST=a=b").setProcessName(processName).addBackendFactory(factory).build();
    }

    @Test
    public void library() throws IOException {
        check("arguments_given", "arguments_dlopen");
        systemVersion = "9.0";
        processName = null;
        check("arguments_given", "arguments_dlopen");
    }

    @Test
    public void program() throws IOException {
        for (BackendFactory factory : backendFactories()) {
            try (Emulator<DarwinFileIO> emulator = createEmulator(factory)) {
                emulator.getMemory().setLibraryResolver(libraryResolver);
                Module program = emulator.getMemory().load(new File(BINARIES, "arguments"));
                assertEquals(0, program.callEntry(emulator, "-one", "zwei ü"));
            }
        }
    }

}
