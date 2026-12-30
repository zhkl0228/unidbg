package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FilenameUtils;

import java.io.File;

/**
 * An app of macOS that has the libraries of iOS: the guest sees it in /Applications, wherever it is here.
 */
final class MacApp implements IOResolver<DarwinFileIO> {

    static final String APPLICATIONS = "/Applications/";

    private final File directory;
    private final String path; // that the guest sees

    /**
     * @param directory that of its bundle
     */
    MacApp(File directory) {
        this.directory = directory.toPath().toAbsolutePath().normalize().toFile();
        this.path = APPLICATIONS + this.directory.getName();
    }

    LibraryFile getProgram() {
        return new AppLibraryFile(HostSystem.findExecutable(directory).getPath().substring(directory.getPath().length()).replace(File.separatorChar, '/'));
    }

    /**
     * @return null for a path that is not in the app
     */
    private File find(String path) {
        return (path + "/").startsWith(this.path + "/") ? new File(directory, path.substring(this.path.length())) : null;
    }

    @Override
    public FileResult<DarwinFileIO> resolve(Emulator<DarwinFileIO> emulator, String pathname, int oflags) {
        File file = find(pathname);
        return file == null || !file.exists() ? null : FileResult.fallback(DarwinResolver.copyFile(file, pathname, oflags));
    }

    private final class AppLibraryFile extends MachOLibraryFile {

        private final String name; // in the app, from its slash on

        AppLibraryFile(String name) {
            super(new File(directory, name));
            this.name = name;
        }

        @Override
        public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
            String library = FilenameUtils.normalize(soName.replace("@executable_path", path + HostSystem.EXECUTABLES).replace("@loader_path", FilenameUtils.getFullPath(getPath())), true);
            File file = find(library);
            return file != null && file.isFile() ? new AppLibraryFile(library.substring(path.length())) : null;
        }

        @Override
        public String getPath() {
            return path + name;
        }
    }

}
