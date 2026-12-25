package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseFileSystem;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.file.Stdin;
import com.github.unidbg.ios.file.Stdout;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

public class DarwinFileSystem extends BaseFileSystem<DarwinFileIO> implements FileSystem<DarwinFileIO>, IOConstants {

    private static final int ENOTEMPTY = 66; // the number that Darwin has

    public DarwinFileSystem(Emulator<DarwinFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    @Override
    protected void initialize(File rootDir) throws IOException {
        super.initialize(rootDir);

        FileUtils.forceMkdir(new File(rootDir, "private"));
    }

    @Override
    public DarwinFileIO createSimpleFileIO(File file, int oflags, String path) {
        return new SimpleFileIO(oflags, file, path);
    }

    @Override
    public DarwinFileIO createDirectoryFileIO(File file, int oflags, String path) {
        return new DirectoryFileIO(oflags, path, file);
    }

    @Override
    protected DarwinFileIO createStdin(int oflags) {
        return new Stdin(oflags);
    }

    @Override
    protected DarwinFileIO createStdout(int oflags, File stdio, String pathname) {
        return new Stdout(oflags, stdio, pathname, IO.STDERR.equals(pathname), null);
    }

    @Override
    protected boolean hasCreat(int oflags) {
        return (oflags & O_CREAT) != 0;
    }

    @Override
    protected boolean hasDirectory(int oflags) {
        return (oflags & O_DIRECTORY) != 0;
    }

    @Override
    protected boolean hasAppend(int oflags) {
        return (oflags & O_APPEND) != 0;
    }

    @Override
    protected boolean hasExcl(int oflags) {
        return (oflags & O_EXCL) != 0;
    }

    @Override
    public int rmdir(String path) {
        int ret = super.rmdir(path);
        return ret == -UnixEmulator.ENOTEMPTY ? -ENOTEMPTY : ret;
    }

    @Override
    public int unlink(String path) {
        int ret = super.unlink(path);
        return ret == -UnixEmulator.EISDIR ? -UnixEmulator.EPERM : ret;
    }

    @Override
    protected void beforeDelete(File file) {
        if (file.exists()) { // not a link that leads nowhere
            FileUtils.deleteQuietly(BaseDarwinFileIO.createAttrFile(file));
        }
    }

    @Override
    protected void onRenamed(File oldFile, File newFile) {
        File attrFile = BaseDarwinFileIO.getAttrFile(oldFile);
        if (newFile.isFile() && attrFile.exists()) { // that of a directory is in it
            try {
                Files.move(attrFile.toPath(), BaseDarwinFileIO.getAttrFile(newFile).toPath(), StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    @Override
    public int rename(String oldPath, String newPath) {
        int ret = super.rename(oldPath, newPath);
        return ret == -UnixEmulator.ENOTEMPTY ? -ENOTEMPTY : ret;
    }
}
