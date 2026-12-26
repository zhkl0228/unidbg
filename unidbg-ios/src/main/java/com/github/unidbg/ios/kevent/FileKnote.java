package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;

/**
 * An event of a descriptor, which is no longer watched for once the guest closes that.
 */
abstract class FileKnote extends Knote {

    private final DarwinFileIO file;

    FileKnote(KEvent kev, DarwinFileIO file) {
        super(kev);
        this.file = file;
    }

    /**
     * @param file what the descriptor is now
     */
    final boolean isFor(DarwinFileIO file) {
        return this.file == file;
    }

}
