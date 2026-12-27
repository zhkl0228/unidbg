package com.github.unidbg.ios.mach;

import com.github.unidbg.file.ios.DarwinFileIO;

/**
 * The port of an open file, by which another process could get a descriptor for it.
 */
public final class FilePort extends MachPort {

    private final DarwinFileIO file;

    /**
     * @param onRelease called once nobody has a right to the port any more
     */
    public FilePort(DarwinFileIO file, Runnable onRelease) {
        super("port of " + file, new MachService() {
            @Override
            public MachMessage handle(MachMessage request) {
                return null;
            }

            @Override
            public void close() {
                onRelease.run();
            }
        });
        this.file = file;
    }

    public DarwinFileIO getFile() {
        return file;
    }

}
