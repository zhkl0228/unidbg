package com.github.unidbg.file;

import java.io.File;

public interface FileSystem<T extends NewFileIO> {

    String DEFAULT_ROOT_FS = "rootfs/default";

    File getRootDir();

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
     * @param data what the file has, which is only in memory
     */
    T createByteArrayFileIO(byte[] data, int oflags, String path);

    /**
     * @return 0 or the negative errno
     */
    int rename(String oldPath, String newPath);

    /**
     * Makes a symbolic link.
     *
     * @param target what the link has, which need not exist
     * @return 0 or the negative errno
     */
    int symlink(String target, String path);

    /**
     * Gives a file another name.
     *
     * @param follow whether a symbolic link at the end of the path is followed
     * @return 0 or the negative errno
     */
    int link(String path, String newPath, boolean follow);

    /**
     * @return what a symbolic link has, null when the path is none
     */
    String readLink(String path);

    /**
     * @return a symbolic link itself and not the file that it leads to, null when the path is none
     */
    T getLink(String path);

    /**
     * @return the path without symbolic links in it, null when it has none
     */
    String followLinks(String path);

    /**
     * Takes what does not matter out of a path, such as "." and "..". The latter leads out of the directory that a symbolic
     * link leads to. The path stays relative, and an empty one stays empty, which no file has.
     */
    String normalize(String path);

    /**
     * @return where a file that is open is by now, from the root directory and without symbolic links
     */
    String getPath(T file);
}
