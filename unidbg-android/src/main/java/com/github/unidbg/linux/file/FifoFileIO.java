package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;

/**
 * A pipe with a name, as mkfifo makes it. Who opens one end waits until somebody opens the other one.
 */
public class FifoFileIO extends PipedFileIO {

    private static final int NOBODY = -1;

    private final Inode inode;
    private final String path;

    private int writersBefore = NOBODY; // as long as only those had it open to write, it has not ended for this one
    private int waitsFor; // the number of the other ends so far, with one more it goes on

    /**
     * @param inode with a pipe
     */
    public FifoFileIO(int oflags, Inode inode, String path) {
        super(oflags, inode.getPipe());
        this.inode = inode;
        this.path = path;
    }

    /**
     * @return whether it can only be opened later: O_NONBLOCK does not wait for somebody who reads
     */
    public boolean isRefused() {
        return writes && !reads && isNonBlock() && !buffer.hasReader();
    }

    private boolean isNonBlock() {
        return (oflags & IOConstants.O_NONBLOCK) != 0;
    }

    private int countOtherEnds() {
        return reads ? buffer.getWritersSoFar() : buffer.getReadersSoFar();
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        super.onOpen(emulator);

        boolean alone = reads ? !buffer.hasWriter() : writes && !buffer.hasReader();
        waitsFor = alone && !isNonBlock() ? countOtherEnds() + 1 : 0;
        if (alone && isNonBlock()) {
            writersBefore = buffer.getWritersSoFar();
        }
    }

    /**
     * @return whether somebody has the other end as well, or had it since this one was opened
     */
    public boolean isOpen() {
        return countOtherEnds() >= waitsFor;
    }

    @Override
    boolean isEnded() {
        return super.isEnded() && buffer.getWritersSoFar() != writersBefore;
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        return inode;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        inode.stat(stat, IO.S_IFIFO, inode.getLinks(), 0);
        return 0;
    }

    @Override
    public String getPath() {
        return path;
    }
}
