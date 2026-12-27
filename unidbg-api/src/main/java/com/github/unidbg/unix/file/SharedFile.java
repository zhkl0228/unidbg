package com.github.unidbg.unix.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseInode;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.OpenFile;

/**
 * A file on the host, whose content a mapping with MAP_SHARED has in common with it.
 */
public interface SharedFile extends FileIO {

    BaseInode getInode(Emulator<?> emulator);

    /**
     * @return the open file on the host for a mapping, which goes on when the descriptor is closed
     */
    OpenFile shareOpenFile();

    /**
     * @param write whether what is stored to the mapping goes to the file
     * @return 0 when it may be mapped, or a negative errno
     */
    int checkMapping(boolean write);

}
