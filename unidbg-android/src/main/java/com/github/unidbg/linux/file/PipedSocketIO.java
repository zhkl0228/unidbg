package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileIO;
import com.sun.jna.Pointer;

import java.io.BufferedInputStream;
import java.io.IOException;

public class PipedSocketIO extends TcpSocket implements FileIO {

    private final PipeBuffer incoming = new PipeBuffer();
    private PipeBuffer outgoing;

    public PipedSocketIO(Emulator<?> emulator) {
        super(emulator);
        this.inputStream = new BufferedInputStream(incoming); // which can peek
    }

    public void connectPeer(PipedSocketIO io) {
        this.setOutgoing(io.incoming);
        io.setOutgoing(this.incoming);
    }

    private void setOutgoing(PipeBuffer outgoing) {
        this.outgoing = outgoing;
        this.outputStream = outgoing.getWriter();
    }

    @Override
    protected boolean hasInput() throws IOException {
        return incoming.canRead() || inputStream.available() > 0;
    }

    @Override
    public int getPollEvents() {
        int events = super.getPollEvents();
        if (incoming.isWriterClosed()) {
            events |= outgoing.isReaderClosed() ? POLLRDHUP | POLLHUP : POLLRDHUP;
        }
        return events;
    }

    @Override
    public long getTotalInput() {
        return incoming.getTotalInput();
    }

    @Override
    protected void shutdownInput() {
        incoming.close();
    }

    @Override
    protected void shutdownOutput() throws IOException {
        outgoing.getWriter().close();
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        flags &= ~MSG_NOSIGNAL;
        final int MSG_EOR = 0x80;
        if (flags == MSG_EOR && dest_addr == null && addrlen == 0) {
            return write(data);
        }

        return super.sendto(data, flags, dest_addr, addrlen);
    }

}
