package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;

import java.util.Map;

/**
 * An event of a descriptor, which is no longer watched for once the guest closes that.
 */
abstract class FileKnote extends Knote {

    private final DarwinFileIO file;

    FileKnote(KEvent kev, DarwinFileIO file) {
        super(kev);
        this.file = file;
    }

    @Override
    final boolean isSourceGone(Map<Integer, DarwinFileIO> files) {
        return files.get((int) ident) != file;
    }

}
