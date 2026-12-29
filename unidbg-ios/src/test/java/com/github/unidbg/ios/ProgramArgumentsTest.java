package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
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
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        builder.addEnv("ARGUMENTS_TEST=a=b").setProcessName(processName);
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
            try (DarwinApp app = open("arguments", factory)) {
                assertEquals(0, app.run("-one", "zwei ü"));
            }
        }
    }

}
