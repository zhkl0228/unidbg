package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.PathLimits;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.unix.IO;

/**
 * A pipe with a name, as mkfifo makes it. Who opens one end waits until somebody opens the other one. A poll and a kqueue
 * tell of the end as for any other pipe, where Darwin only tells of the data.
 */
public final class FifoFileIO extends PipedFileIO {

    private static final int NOBODY = -1;

    private final DarwinInode inode;
    private final String path;

    private int writersBefore = NOBODY; // as long as only those had it open to write, it has not ended for this one
    private int waitsFor; // the number of the other ends so far, with one more it goes on

    /**
     * @param inode with a pipe
     */
    public FifoFileIO(int oflags, DarwinInode inode, String path) {
        super(oflags, inode.getPipe());
        this.inode = inode;
        this.path = path;
    }

    private boolean isNonBlock() {
        return (oflags & IOConstants.O_NONBLOCK) != 0;
    }

    /**
     * @return whether it can only be opened later: O_NONBLOCK does not wait for somebody who reads
     */
    public boolean isRefused() {
        return !reads && isNonBlock() && !buffer.hasReader();
    }

    private int countOtherEnds() {
        return reads ? buffer.getWritersSoFar() : buffer.getReadersSoFar();
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        super.onOpen(emulator);

        boolean alone = reads ? !buffer.hasWriter() : !buffer.hasReader();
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
    protected boolean isInputEnded() {
        return super.isInputEnded() && buffer.getWritersSoFar() != writersBefore;
    }

    @Override
    protected int available() {
        return reads ? super.available() : 0;
    }

    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        return inode;
    }

    @Override
    protected vtype getType(Emulator<?> emulator) {
        return vtype.VFIFO;
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.FILE;
    }

    @Override
    public int fstatfs(StatFS statFS) {
        DarwinVolume.of(path).stat(statFS);
        return 0;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        inode.stat(stat, path, IO.S_IFIFO, inode.getLinks(), 0);
        return 0;
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public String toString() {
        return path;
    }

}
