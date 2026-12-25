package com.github.unidbg.file;

import java.io.File;

public interface FileSystem<T extends NewFileIO> {

    String DEFAULT_ROOT_FS = "rootfs/default";
    String DEFAULT_WORK_DIR = "unidbg_work";

    File getRootDir();

    /**
     * @return the directory unidbg_work in the root directory
     */
    File createWorkDir();

    FileResult<T> open(String pathname, int oflags);

    /**
     * @return 0 or the negative errno
     */
    int unlink(String path);

    /**
     * @return 0 or the negative errno
     */
    int mkdir(String path, int mode);

    /**
     * @return 0 or the negative errno
     */
    int rmdir(String path);

    T createSimpleFileIO(File file, int oflags, String path);

    T createDirectoryFileIO(File file, int oflags, String path);

    /**
     * @return 0 or the negative errno
     */
    int rename(String oldPath, String newPath);
}
