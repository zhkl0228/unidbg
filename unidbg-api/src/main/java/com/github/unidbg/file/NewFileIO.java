package com.github.unidbg.file;

import com.github.unidbg.Emulator;

public interface NewFileIO extends FileIO {

    boolean canRead();

    /**
     * The guest opened the file and has a descriptor of it from now on, which it does not get for a stat or an access.
     */
    default void onOpen(Emulator<?> emulator) {
    }

}
