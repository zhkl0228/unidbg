package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FilenameUtils;

import java.io.File;

/**
 * A program of macOS, or a library that does not come with the system: the guest sees it where it is.
 */
final class HostLibraryFile extends MachOLibraryFile {

    private final File program;

    HostLibraryFile(File program) {
        this(program, program);
    }

    private HostLibraryFile(File file, File program) {
        super(file);
        this.program = program;
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        String path = FilenameUtils.normalize(soName.replace("@executable_path", program.getParent()).replace("@loader_path", file.getParent()), true);
        File library = new File(path);
        return library.isFile() && HostSystem.findFile(path) == null ? new HostLibraryFile(library, program) : null;
    }

    @Override
    public String getPath() {
        return file.getPath();
    }

}
