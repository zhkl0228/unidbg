package com.github.unidbg.unix.file;

/**
 * The data in a pipe, and how many have its ends open: of one with a name that can be any number.
 */
public class PipeQueue extends DataQueue {

    private int readers;
    private int writers;
    private int readersSoFar;
    private int writersSoFar;
    private int ends; // how often the last of those that write closed it

    public final void open(boolean reads, boolean writes) {
        if (reads) {
            readers++;
            readersSoFar++;
        }
        if (writes) {
            writers++;
            writersSoFar++;
        }
    }

    public final void close(boolean reads, boolean writes) {
        if (reads && --readers == 0) {
            onSpace(); // a write that waits has something to tell
        }
        if (writes && --writers == 0) {
            ends++;
        }
    }

    public final boolean hasReader() {
        return readers > 0;
    }

    public final boolean hasWriter() {
        return writers > 0;
    }

    /**
     * @return how many have opened it to read, those that closed it again among them
     */
    public final int getReadersSoFar() {
        return readersSoFar;
    }

    public final int getWritersSoFar() {
        return writersSoFar;
    }

    /**
     * @return how much was written so far, and one more for each end of the data
     */
    public final long getTotalInput() {
        return getTotalWritten() + ends;
    }

}
